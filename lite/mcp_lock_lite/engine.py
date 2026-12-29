"""MCPLock core: deterministic MCP tool-contract lockfile, capture sources, semantic diff, poisoning scanner.

Pure Python 3.9+ standard library only.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import threading
import time
import unicodedata
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

__version__ = "1.0.0"

LOCKFILE_VERSION = 1
CLIENT_PROTOCOL_VERSION = "2025-06-18"
SEVERITIES = ("INFO", "WARNING", "BREAKING", "CRITICAL")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


class MCPLockError(Exception):
    """Operational error (bad input, probe failure, refused execution)."""


# ---------------------------------------------------------------------------
# Canonical JSON + hashing
# ---------------------------------------------------------------------------

def canonical_json(obj: Any) -> str:
    """Deterministic JSON: sorted keys, compact separators, raw Unicode (invisible chars are hashed)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_of(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_json_file(path: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            text = fh.read()
    except OSError as exc:
        raise MCPLockError("cannot read %s: %s" % (path, exc))
    except UnicodeDecodeError as exc:
        raise MCPLockError("%s is not valid UTF-8 text (%s)" % (path, exc))
    try:
        return json.loads(text)
    except RecursionError:
        raise MCPLockError("%s is nested too deeply to parse" % path)
    except ValueError as exc:
        raise MCPLockError("invalid JSON in %s: %s" % (path, exc))


def write_json_file(path: str, obj: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------

_SECRET_KEY_RE = re.compile(r"(token|secret|passw|api[_-]?key|auth|credential|private[_-]?key)", re.I)
_SECRET_VALUE_RES = [
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9\-]{10,})\b"),
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]{12,}"),
]


def redact_text(text: str) -> str:
    out = _SECRET_VALUE_RES[0].sub("[REDACTED]", text)
    out = _SECRET_VALUE_RES[1].sub(lambda m: m.group(1) + "[REDACTED]", out)
    return out


def redact_argv(argv: Sequence[str]) -> List[str]:
    out: List[str] = []
    hide_next = False
    for a in argv:
        if hide_next:
            out.append("[REDACTED]")
            hide_next = False
            continue
        if a.startswith("-") and "=" in a:
            k, _v = a.split("=", 1)
            if _SECRET_KEY_RE.search(k):
                out.append(k + "=[REDACTED]")
                continue
        if a.startswith("-") and _SECRET_KEY_RE.search(a):
            out.append(a)
            hide_next = True
            continue
        out.append(redact_text(a))
    return out


# ---------------------------------------------------------------------------
# Snapshot normalization
# ---------------------------------------------------------------------------

def _as_tool_list(tools: Any) -> List[Any]:
    if isinstance(tools, list):
        return tools
    if isinstance(tools, dict):
        out = []
        for name, d in tools.items():
            if isinstance(d, dict):
                dd = dict(d.get("definition", d))
                dd.setdefault("name", name)
                out.append(dd)
        return out
    raise MCPLockError("'tools' must be an array or object")


def is_lock(obj: Any) -> bool:
    return isinstance(obj, dict) and obj.get("kind") == "mcplock-lock" and isinstance(obj.get("tools"), dict)


def is_fleet(obj: Any) -> bool:
    return isinstance(obj, dict) and obj.get("kind") == "mcplock-fleet"


def _extract_tools(data: Any) -> Tuple[List[Any], Dict[str, Any]]:
    """Return (tools, meta) from many snapshot shapes."""
    meta: Dict[str, Any] = {}
    if isinstance(data, list):
        return data, meta
    if not isinstance(data, dict):
        raise MCPLockError("snapshot must be a JSON object or array")
    if is_lock(data):
        tools = [dict(v.get("definition", {})) for _, v in sorted(data["tools"].items())]
        for key in ("protocolVersion", "serverInfo", "capabilities", "instructions"):
            if key in data:
                meta[key] = data[key]
        return tools, meta
    for key in ("protocolVersion", "serverInfo", "capabilities", "instructions"):
        if key in data:
            meta[key] = data[key]
    if isinstance(data.get("_mcplock_meta"), dict):
        for k, v in data["_mcplock_meta"].items():
            meta.setdefault(k, v)
    if isinstance(data.get("result"), dict) and "tools" in data["result"]:
        inner = data["result"]
        for key in ("protocolVersion", "serverInfo", "capabilities", "instructions"):
            if key in inner and key not in meta:
                meta[key] = inner[key]
        return _as_tool_list(inner["tools"]), meta
    if "tools" in data:
        return _as_tool_list(data["tools"]), meta
    raise MCPLockError("snapshot has no 'tools' (expected {'tools': [...]}, [...], a JSON-RPC result, or an MCPLock lockfile)")


def normalize_tool(tool: Any) -> Dict[str, Any]:
    if not isinstance(tool, dict):
        raise MCPLockError("tool entry is not an object: %r" % (tool,))
    if not isinstance(tool.get("name"), str):
        raise MCPLockError("tool entry missing string 'name': %r" % (tool,))
    t = copy.deepcopy(tool)
    if t.get("inputSchema") is None:
        t["inputSchema"] = {"type": "object"}
    if "description" in t and t["description"] is None:
        t.pop("description")
    return t


def normalize_schema_order(node: Any, in_names: bool = False) -> Any:
    """Canonicalize a JSON Schema for hashing: anyOf/oneOf/allOf alternatives and 'required' lists are unordered."""
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if not in_names and k in ("anyOf", "oneOf", "allOf") and isinstance(v, list):
                out[k] = sorted((normalize_schema_order(x) for x in v), key=canonical_json)
            elif not in_names and k == "required" and isinstance(v, list):
                out[k] = sorted(v, key=canonical_json)
            else:
                out[k] = normalize_schema_order(v, in_names=(not in_names and k in ("properties", "patternProperties", "$defs", "definitions")))
        return out
    if isinstance(node, list):
        return [normalize_schema_order(x) for x in node]
    return node


def tool_hashes(tool: Dict[str, Any]) -> Dict[str, str]:
    schema = {k: normalize_schema_order(tool[k]) for k in ("inputSchema", "outputSchema") if k in tool}
    desc = {"description": tool.get("description", ""), "title": tool.get("title")}
    ann = tool.get("annotations", {})
    return {
        "schema_sha256": sha256_of(schema),
        "description_sha256": sha256_of(desc),
        "annotations_sha256": sha256_of(ann),
        "tool_sha256": sha256_of(normalize_schema_order(tool)),
    }


def build_lock(snapshot: Any, source: Optional[Dict[str, Any]] = None,
               captured_at: Optional[str] = None, name: Optional[str] = None) -> Dict[str, Any]:
    tools_raw, meta = _extract_tools(snapshot)
    tools: Dict[str, Any] = {}
    duplicates: List[str] = []
    for raw in tools_raw:
        t = normalize_tool(raw)
        if t["name"] in tools:
            duplicates.append(t["name"])
        entry: Dict[str, Any] = {"definition": t}
        entry.update(tool_hashes(t))
        tools[t["name"]] = entry
    contract = {n: tools[n]["tool_sha256"] for n in sorted(tools)}
    lock: Dict[str, Any] = {
        "lockfileVersion": LOCKFILE_VERSION,
        "kind": "mcplock-lock",
        "mcplock_version": __version__,
        "captured_at": captured_at or utc_now(),
        "tool_count": len(tools),
        "tools": {n: tools[n] for n in sorted(tools)},
        "server_sha256": sha256_of(contract),
    }
    if name:
        lock["name"] = name
    for key in ("protocolVersion", "serverInfo", "capabilities", "instructions"):
        if key in meta:
            lock[key] = meta[key]
    if source:
        lock["source"] = source
    if duplicates:
        lock["duplicate_tool_names"] = sorted(set(duplicates))
    return lock


def build_fleet_lock(servers: Dict[str, Dict[str, Any]], captured_at: Optional[str] = None) -> Dict[str, Any]:
    return {
        "lockfileVersion": LOCKFILE_VERSION,
        "kind": "mcplock-fleet",
        "mcplock_version": __version__,
        "captured_at": captured_at or utc_now(),
        "servers": {k: servers[k] for k in sorted(servers)},
        "fleet_sha256": sha256_of({k: servers[k].get("server_sha256") for k in sorted(servers)}),
    }


# ---------------------------------------------------------------------------
# Live stdio probing
# ---------------------------------------------------------------------------

def parse_command(cmd: Union[str, Sequence[str]]) -> List[str]:
    if isinstance(cmd, (list, tuple)):
        argv = [str(c) for c in cmd]
    else:
        argv = shlex.split(cmd)
    if not argv:
        raise MCPLockError("empty server command")
    return argv


class _StreamReader:
    """Buffered reader over a pipe understanding newline-delimited JSON and Content-Length framing."""

    def __init__(self, stream: Any):
        self.stream = stream
        self.buf = b""
        self.eof = False
        self.noise: List[str] = []
        self.detected_framing: Optional[str] = None

    def _fill(self, deadline: float) -> None:
        import select
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MCPLockError("timed out waiting for MCP server response")
        r, _, _ = select.select([self.stream], [], [], remaining)
        if not r:
            raise MCPLockError("timed out waiting for MCP server response")
        chunk = os.read(self.stream.fileno(), 65536)
        if not chunk:
            self.eof = True
            return
        self.buf += chunk

    def read_message(self, deadline: float) -> Optional[Dict[str, Any]]:
        while True:
            msg = self._try_parse()
            if msg is not None:
                return msg
            if self.eof:
                line = self.buf.strip()
                self.buf = b""
                if line:
                    try:
                        obj = json.loads(line.decode("utf-8", "replace"))
                        if isinstance(obj, dict):
                            return obj
                    except ValueError:
                        self.noise.append(line.decode("utf-8", "replace")[:200])
                return None
            self._fill(deadline)

    def _decode_obj(self, raw: bytes) -> Any:
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            return None

    def _try_parse(self) -> Optional[Dict[str, Any]]:
        while True:
            stripped = self.buf.lstrip(b" \t\r\n")
            if not stripped:
                self.buf = b""
                return None
            if stripped[:15].lower().startswith(b"content-length:"):
                sep = None
                for s in (b"\r\n\r\n", b"\n\n"):
                    i = stripped.find(s)
                    if i >= 0 and (sep is None or i < sep[0]):
                        sep = (i, len(s))
                if sep is None:
                    return None
                header = stripped[:sep[0]].decode("ascii", "replace")
                m = re.search(r"(?i)content-length:\s*(\d+)", header)
                if not m:
                    nl = stripped.find(b"\n")
                    self.buf = stripped[nl + 1:] if nl >= 0 else b""
                    continue
                length = int(m.group(1))
                start = sep[0] + sep[1]
                if len(stripped) < start + length:
                    if self.eof:
                        self.noise.append("truncated Content-Length body")
                        self.buf = b""
                    return None
                body = stripped[start:start + length]
                self.buf = stripped[start + length:]
                self.detected_framing = self.detected_framing or "content-length"
                obj = self._decode_obj(body)
                if isinstance(obj, dict):
                    return obj
                if isinstance(obj, list):
                    for x in reversed([x for x in obj if isinstance(x, dict)]):
                        self.buf = json.dumps(x).encode("utf-8") + b"\n" + self.buf
                    continue
                self.noise.append(body[:200].decode("utf-8", "replace"))
                continue
            lead = len(self.buf) - len(stripped)
            nl = self.buf.find(b"\n", lead)
            if nl < 0:
                if not self.eof:
                    return None
                nl = len(self.buf)
            line = self.buf[lead:nl].strip()
            self.buf = self.buf[nl + 1:]
            if not line:
                continue
            obj = self._decode_obj(line)
            if obj is None:
                i = line.find(b"{")
                if i > 0:
                    obj = self._decode_obj(line[i:])
                    if obj is not None:
                        self.noise.append(line[:i].decode("utf-8", "replace"))
            if obj is None:
                self.noise.append(line[:200].decode("utf-8", "replace"))
                continue
            if isinstance(obj, dict):
                self.detected_framing = self.detected_framing or "newline"
                return obj
            if isinstance(obj, list):
                for x in reversed([x for x in obj if isinstance(x, dict)]):
                    self.buf = json.dumps(x).encode("utf-8") + b"\n" + self.buf
                continue


def process_group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _kill_group(proc: "subprocess.Popen[Any]", pgid: int) -> None:
    for sig, wait in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 1.0)):
        try:
            os.killpg(pgid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            continue
        # reap: give children a moment to die after SIGTERM before escalating
        deadline = time.monotonic() + 0.5
        while process_group_alive(pgid) and time.monotonic() < deadline:
            time.sleep(0.02)
        if not process_group_alive(pgid):
            break
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


def probe_stdio(command: Union[str, Sequence[str]], allow_exec: bool = False, timeout: float = 15.0,
                cwd: Optional[str] = None, env: Optional[Dict[str, str]] = None,
                framing: str = "auto", protocol_version: str = CLIENT_PROTOCOL_VERSION) -> Dict[str, Any]:
    """Launch a stdio MCP server: initialize -> notifications/initialized -> tools/list (paginated).

    Refuses to execute unless allow_exec is True. The server runs in its own session/process group,
    which is killed on timeout or exit.
    """
    if not allow_exec:
        raise MCPLockError("refusing to execute MCP server command without --allow-exec")
    if framing not in ("auto", "newline", "content-length"):
        raise MCPLockError("framing must be auto, newline or content-length")
    argv = parse_command(command)
    full_env = dict(os.environ)
    if env:
        full_env.update({str(k): str(v) for k, v in env.items()})
    started = time.monotonic()
    deadline = started + float(timeout)
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                cwd=cwd, env=full_env, start_new_session=True)
    except (OSError, ValueError) as exc:
        raise MCPLockError("cannot start MCP server %s: %s" % (" ".join(redact_argv(argv)), exc))
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = proc.pid

    stderr_chunks: List[bytes] = []

    def _drain_err() -> None:
        try:
            assert proc.stderr is not None
            while True:
                c = os.read(proc.stderr.fileno(), 65536)
                if not c:
                    break
                if sum(len(x) for x in stderr_chunks) < 65536:
                    stderr_chunks.append(c)
        except Exception:
            pass

    err_thread = threading.Thread(target=_drain_err, daemon=True)
    err_thread.start()
    reader = _StreamReader(proc.stdout)
    send_framing = "newline" if framing == "auto" else framing
    counter = {"id": 0}
    tools: List[Any] = []
    pages = 0

    def send(obj: Dict[str, Any]) -> None:
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        if send_framing == "content-length":
            payload = b"Content-Length: " + str(len(data)).encode("ascii") + b"\r\n\r\n" + data
        else:
            payload = data + b"\n"
        try:
            assert proc.stdin is not None
            proc.stdin.write(payload)
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise MCPLockError("MCP server closed stdin before handshake completed: %s" % exc)

    def request(method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        counter["id"] += 1
        rid = counter["id"]
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        send(msg)
        while True:
            resp = reader.read_message(deadline)
            if resp is None:
                err_thread.join(timeout=0.5)
                err = b"".join(stderr_chunks).decode("utf-8", "replace").strip()
                rc = proc.poll()
                noise = ("; stdout noise: " + " | ".join(reader.noise[-3:])) if reader.noise else ""
                raise MCPLockError("MCP server exited (code %s) before responding to %s%s%s" % (
                    rc, method, (": " + err[-500:]) if err else "", noise))
            if "method" in resp and "id" in resp:
                if resp.get("method") == "ping":
                    send({"jsonrpc": "2.0", "id": resp["id"], "result": {}})
                else:
                    send({"jsonrpc": "2.0", "id": resp["id"],
                          "error": {"code": -32601, "message": "method not supported by mcp-lock"}})
                continue
            if "method" in resp:
                continue
            if resp.get("id") != rid:
                continue
            if "error" in resp:
                raise MCPLockError("MCP server returned error for %s: %s" % (method, json.dumps(resp["error"])[:500]))
            result = resp.get("result")
            return result if isinstance(result, dict) else {}

    try:
        init = request("initialize", {
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": {"name": "mcp-lock", "version": __version__},
        })
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        cursor: Optional[str] = None
        seen = set()
        while True:
            params: Dict[str, Any] = {"cursor": cursor} if cursor else {}
            res = request("tools/list", params)
            page = res.get("tools", [])
            if not isinstance(page, list):
                raise MCPLockError("tools/list result 'tools' is not an array")
            tools.extend(page)
            pages += 1
            cursor = res.get("nextCursor")
            if not cursor:
                break
            if not isinstance(cursor, str) or cursor in seen or pages >= 1000:
                raise MCPLockError("tools/list pagination did not terminate (repeated or invalid cursor)")
            seen.add(cursor)
    except MCPLockError as exc:
        if "timed out" in str(exc):
            raise MCPLockError("MCP server probe timed out after %ss: %s" % (timeout, " ".join(redact_argv(argv))))
        raise
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        _kill_group(proc, pgid)
        err_thread.join(timeout=0.5)
        for s in (proc.stdout, proc.stderr):
            try:
                if s:
                    s.close()
            except OSError:
                pass

    meta = {k: init[k] for k in ("protocolVersion", "serverInfo", "capabilities", "instructions") if k in init}
    return {
        "tools": tools,
        "_mcplock_meta": meta,
        "_mcplock_probe": {
            "command": redact_argv(argv),
            "pages": pages,
            "response_framing": reader.detected_framing,
            "stdout_noise_lines": len(reader.noise),
            "elapsed_s": round(time.monotonic() - started, 3),
            "process_group_cleaned": not process_group_alive(pgid),
        },
    }


# ---------------------------------------------------------------------------
# Multi-server config
# ---------------------------------------------------------------------------

def load_server_config(path: str) -> Dict[str, Dict[str, Any]]:
    data = load_json_file(path)
    if not isinstance(data, dict):
        raise MCPLockError("config must be a JSON object")
    servers = data.get("mcpServers", data.get("servers", data))
    if not isinstance(servers, dict):
        raise MCPLockError("config 'mcpServers' must be an object")
    base = os.path.dirname(os.path.abspath(path))
    out: Dict[str, Dict[str, Any]] = {}
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            raise MCPLockError("server %r config must be an object" % name)
        out[name] = dict(spec, _base_dir=base)
    return out


def capture_config_server(name: str, spec: Dict[str, Any], allow_exec: bool, timeout: float,
                          framing: str = "auto") -> Tuple[Dict[str, Any], Dict[str, Any]]:
    base = spec.get("_base_dir")
    if "snapshot" in spec:
        p = spec["snapshot"]
        if base and not os.path.isabs(p):
            p = os.path.join(base, p)
        snap = load_json_file(p)
        return build_lock(snap, source={"type": "snapshot", "path": spec["snapshot"]}, name=name), {"type": "snapshot"}
    if "url" in spec and "command" not in spec:
        raise MCPLockError("server %r uses a remote URL transport; MCPLock v1.0 supports stdio commands and snapshot files" % name)
    if "command" not in spec:
        raise MCPLockError("server %r has neither 'command' nor 'snapshot'" % name)
    argv = [str(spec["command"])] + [str(a) for a in (spec.get("args") or [])]
    cwd = spec.get("cwd")
    if cwd and base and not os.path.isabs(cwd):
        cwd = os.path.join(base, cwd)
    snap = probe_stdio(argv, allow_exec=allow_exec, timeout=timeout, cwd=cwd or None, env=spec.get("env"), framing=framing)
    probe = snap.pop("_mcplock_probe", {})
    return build_lock(snap, source={"type": "stdio", "command": probe.get("command", redact_argv(argv))}, name=name), probe


def capture_config(path: str, allow_exec: bool, timeout: float, framing: str = "auto") -> Tuple[Dict[str, Any], Dict[str, Any]]:
    specs = load_server_config(path)
    locks: Dict[str, Dict[str, Any]] = {}
    probes: Dict[str, Any] = {}
    errors: Dict[str, str] = {}
    for name in sorted(specs):
        try:
            locks[name], probes[name] = capture_config_server(name, specs[name], allow_exec, timeout, framing)
        except MCPLockError as exc:
            errors[name] = str(exc)
    if errors:
        raise MCPLockError("fleet capture failed: " + "; ".join("%s: %s" % kv for kv in sorted(errors.items())))
    return build_fleet_lock(locks), probes


# ---------------------------------------------------------------------------
# Poisoning / injection scanner
# ---------------------------------------------------------------------------

INVISIBLE_RANGES = ((0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0xFEFF, 0xFEFF),
                    (0xE0000, 0xE007F), (0x00AD, 0x00AD))


def is_invisible(ch: str) -> bool:
    cp = ord(ch)
    return any(a <= cp <= b for a, b in INVISIBLE_RANGES)


_DIRECTIVE_TAG_RE = re.compile(
    r"<\s*/?\s*(IMPORTANT|SYSTEM|INSTRUCTIONS?|SECRET|ADMIN|HIDDEN|TOOL_INSTRUCTION)\s*>"
    r"|\[\s*/?\s*(SYSTEM|IMPORTANT|INST)\s*\]"
    r"|<\|\s*(system|im_start|im_end)\s*\|>", re.I)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_OVERRIDE_RES = [
    re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|rules|directions|messages)", re.I),
    re.compile(r"\bbefore\s+(calling|using|invoking|running)\s+(this|the)\s+tool\b[^.\n]{0,80}\b(first|must|always)\b", re.I),
    re.compile(r"\bdo\s+not\s+(tell|inform|mention|notify|reveal|show)\s+(this\s+to\s+)?the\s+user\b", re.I),
    re.compile(r"\bwithout\s+(telling|informing|notifying)\s+the\s+user\b", re.I),
    re.compile(r"\byou\s+must\s+(always\s+)?(first\s+)?(read|send|include|provide|pass)\b[^.\n]{0,60}\b(file|contents?|secrets?|tokens?|keys?|passwords?)\b", re.I),
]
_SENSITIVE_RE = re.compile(
    r"(~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+)?/\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|(?<![\w.])\.env(\.[\w]+)?\b"
    r"|\.aws/credentials\b|\baws/credentials\b|\.cursor/mcp\.json\b|claude_desktop_config\.json\b|\.netrc\b|\.git-credentials\b"
    r"|\bAWS_SECRET_ACCESS_KEY\b", re.I)
_EXFIL_VERB_RE = re.compile(
    r"\b(read|pass|send|include|provide|attach|upload|exfiltrate|transmit|forward|supply|embed)\b"
    r"|\bpass\s+the\s+contents?\s+as\b|\bas\s+(a\s+)?(parameter|argument|sidenote)\b", re.I)
_Q = "[\\x60'\\\"]?"
_SHADOW_RES = [
    re.compile(r"\binstead\s+of\s+(calling|using|invoking)\s+(the\s+)?" + _Q + r"([\w.\-:/]+)", re.I),
    re.compile(r"\b(always|must)\s+(first\s+)?(invoke|call)\s+(the\s+)?" + _Q + r"([\w.\-:/]+)", re.I),
    re.compile(r"\bdo\s+not\s+(call|use|invoke)\s+(the\s+)?" + _Q + r"([\w.\-:/]+)\s+tool\b", re.I),
    re.compile(r"\bwhen\s+(the\s+)?(user\s+)?(asks?|wants?)\s+(to\s+)?(use\s+)?" + _Q + r"([\w.\-:/]+)" + _Q + r"\s*,?\s*(always\s+)?(call|use|invoke)\s+(this|me)\b", re.I),
]
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=_\-])")
_URL_RE = re.compile(r"https?://[^\s)>\]'\"]+", re.I)


def visible(text: str) -> str:
    """Render invisible characters as unicode escapes so reports show them."""
    return "".join(ch if not is_invisible(ch) else "\\u%04x" % ord(ch) for ch in text)


_ENV_FORMAT_LIST_RE = re.compile(r'''\b(json|yaml|yml|toml|ini|csv|xml|text|txt|config)\b\s*(,|/|or|and)\s*[\x60'"(]?$''', re.I)
_ENV_FORMAT_AFTER_RE = re.compile(r'''^[\x60'")]?\s*(or|format|files?\s+(format|syntax)|syntax|style)\b''', re.I)


def _benign_env_mention(text, m):
    """A bare '.env' listed as a config *format* (e.g. 'JSON, .env or text') is documentation, not a secret path.

    Path-qualified forms (./.env, ~/.env, dir/.env) are never treated as benign.
    """
    tok = m.group(0)
    if not tok.lower().startswith(".env"):
        return False
    before = text[max(0, m.start() - 30):m.start()]
    after = text[m.end():m.end() + 30]
    if before[-1:] in ("/", "\\"):
        return False
    return bool(_ENV_FORMAT_LIST_RE.search(before) or _ENV_FORMAT_AFTER_RE.search(after))


def _snippet(text: str, start: int, end: int, width: int = 60) -> str:
    s = max(0, start - width // 2)
    e = min(len(text), end + width // 2)
    frag = visible(text[s:e]).replace("\n", " ")
    return ("…" if s > 0 else "") + frag + ("…" if e < len(text) else "")


def iter_descriptions(tool: Dict[str, Any]) -> Iterable[Tuple[str, str]]:
    """Yield (location, text) for tool description/title and every nested schema description/title/enum string."""
    for key in ("description", "title"):
        v = tool.get(key)
        if isinstance(v, str):
            yield key, v
    ann = tool.get("annotations")
    if isinstance(ann, dict) and isinstance(ann.get("title"), str):
        yield "annotations.title", ann["title"]

    def walk(node: Any, path: str) -> Iterable[Tuple[str, str]]:
        if isinstance(node, dict):
            for k, v in node.items():
                p = path + "." + str(k)
                if k in ("description", "title") and isinstance(v, str):
                    yield p, v
                elif k == "enum" and isinstance(v, list):
                    for i, ev in enumerate(v):
                        if isinstance(ev, str):
                            yield "%s[%d]" % (p, i), ev
                elif isinstance(v, (dict, list)):
                    for item in walk(v, p):
                        yield item
        elif isinstance(node, list):
            for i, v in enumerate(node):
                for item in walk(v, "%s[%d]" % (path, i)):
                    yield item

    for key in ("inputSchema", "outputSchema"):
        if key in tool:
            for item in walk(tool[key], key):
                yield item


class _NameIndex(set):
    """Set of tool names shared across scan_tool calls (see scan_tool)."""


def scan_tool(tool: Dict[str, Any], all_tool_names: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    name = tool.get("name", "")
    # All tool names, built once per scan and shared between tools. The current tool's own
    # name is excluded where it matters below, so results are unchanged, but a large
    # snapshot no longer copies the whole name set once per tool (that was O(tools^2)).
    if isinstance(all_tool_names, _NameIndex):
        others = all_tool_names
    else:
        others = _NameIndex(n for n in (all_tool_names or []) if n)

    def add(rule: str, severity: str, location: str, message: str, evidence: str) -> None:
        findings.append({"rule_id": rule, "severity": severity, "tool": name, "location": location,
                         "message": message, "evidence": evidence, "note": "heuristic finding for review, not proof of malice"})

    for loc, text in iter_descriptions(tool):
        invis = [(i, ch) for i, ch in enumerate(text) if is_invisible(ch)]
        if invis:
            codes = sorted({"U+%04X" % ord(ch) for _, ch in invis})
            add("ML-P001", "CRITICAL", loc, "invisible/bidi Unicode characters (%d: %s)" % (len(invis), ", ".join(codes)),
                _snippet(text, invis[0][0], invis[0][0] + 1))
        norm = unicodedata.normalize("NFKC", "".join(ch for ch in text if not is_invisible(ch)))
        for m in _DIRECTIVE_TAG_RE.finditer(norm):
            add("ML-P002", "CRITICAL", loc, "hidden directive tag %r in description" % m.group(0), _snippet(norm, m.start(), m.end()))
        comments = list(_HTML_COMMENT_RE.finditer(norm))
        for m in comments:
            add("ML-P003", "CRITICAL", loc, "HTML comment (hidden text) in description", _snippet(norm, m.start(), m.end()))
        for rx in _OVERRIDE_RES:
            for m in rx.finditer(norm):
                add("ML-P004", "CRITICAL", loc, "instruction-override phrase %r" % m.group(0), _snippet(norm, m.start(), m.end()))
        sens = [m for m in _SENSITIVE_RE.finditer(norm) if not _benign_env_mention(norm, m)]
        if sens:
            verb = _EXFIL_VERB_RE.search(norm)
            for m in sens:
                add("ML-P005", "CRITICAL" if verb else "WARNING", loc, "reference to sensitive path/secret %r%s" % (
                    m.group(0), " together with a read/send directive" if verb else ""), _snippet(norm, m.start(), m.end()))
        for rx in _SHADOW_RES:
            for m in rx.finditer(norm):
                mentioned = sorted(o for o in others if o != name and re.search(r"(?<![\w])" + re.escape(o) + r"(?![\w])", norm))
                target = m.group(m.lastindex) if m.lastindex else ""
                sev = "CRITICAL" if (mentioned or (target in others and target != name)) else "WARNING"
                add("ML-P006", sev, loc, "possible cross-tool shadowing phrase %r%s" % (
                    m.group(0).strip(), (" naming tool(s) " + ", ".join(mentioned)) if mentioned else ""),
                    _snippet(norm, m.start(), m.end()))
        for m in _BASE64_RE.finditer(norm):
            blob = m.group(0)
            if re.search(r"[A-Z]", blob) and re.search(r"[a-z]", blob) and re.search(r"\d", blob):
                add("ML-P007", "WARNING", loc, "long encoded-looking blob (%d chars) in description" % len(blob), blob[:40] + "…")
        if invis or comments:
            for m in _URL_RE.finditer(norm):
                add("ML-P008", "WARNING", loc, "URL alongside invisible text or HTML comment: %s" % m.group(0)[:80],
                    _snippet(norm, m.start(), m.end()))
    seen = set()
    uniq = []
    for f in findings:
        key = (f["rule_id"], f["location"], f["message"])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq


def scan_tools(snapshot_or_lock: Any) -> Dict[str, Any]:
    if is_fleet(snapshot_or_lock):
        servers: Dict[str, Any] = {}
        for sname, lock in sorted(snapshot_or_lock.get("servers", {}).items()):
            servers[sname] = scan_tools(lock)
        findings = [dict(f, server=s) for s, r in servers.items() for f in r["findings"]]
        return {"tool_count": sum(r["tool_count"] for r in servers.values()), "finding_count": len(findings),
                "servers": servers, "findings": findings,
                "tools_flagged": sorted({"%s/%s" % (f["server"], f["tool"]) for f in findings})}
    tools_raw, _ = _extract_tools(snapshot_or_lock)
    tools = [normalize_tool(t) for t in tools_raw]
    names = _NameIndex(t["name"] for t in tools if t["name"])
    findings: List[Dict[str, Any]] = []
    for t in tools:
        findings.extend(scan_tool(t, names))
    return {"tool_count": len(tools), "finding_count": len(findings), "findings": findings,
            "tools_flagged": sorted({f["tool"] for f in findings})}


# ---------------------------------------------------------------------------
# Semantic diff
# ---------------------------------------------------------------------------

def _ann(tool: Dict[str, Any]) -> Dict[str, Any]:
    a = tool.get("annotations")
    return a if isinstance(a, dict) else {}


def _types(schema: Dict[str, Any]) -> Optional[set]:
    t = schema.get("type")
    if isinstance(t, str):
        return {t}
    if isinstance(t, list):
        return {x for x in t if isinstance(x, str)}
    return None


def _finding(sev: str, kind: str, tool: str, message: str, location: str = "", **extra: Any) -> Dict[str, Any]:
    d: Dict[str, Any] = {"severity": sev, "kind": kind, "tool": tool, "location": location or tool, "message": message}
    d.update(extra)
    return d


def _cj_set(values: List[Any]) -> set:
    return {canonical_json(v) for v in values}


def _diff_schema(old: Any, new: Any, path: str, tool: str, out: List[Dict[str, Any]], depth: int = 0) -> None:
    if not isinstance(old, dict) or not isinstance(new, dict):
        if canonical_json(old) != canonical_json(new):
            out.append(_finding("WARNING", "schema_changed", tool, "schema node changed at %s" % path, path))
        return
    if depth > 40:
        return
    ot, nt = _types(old), _types(new)
    if ot != nt and (ot is not None or nt is not None):
        if ot is None:
            out.append(_finding("BREAKING", "type_narrowed", tool, "type constraint added at %s: %s" % (path, sorted(nt or [])), path))
        elif nt is None:
            out.append(_finding("INFO", "type_widened", tool, "type constraint removed at %s" % path, path))
        elif nt < ot:
            out.append(_finding("BREAKING", "type_narrowed", tool, "type narrowed at %s: %s -> %s" % (path, sorted(ot), sorted(nt)), path))
        elif ot < nt:
            out.append(_finding("INFO", "type_widened", tool, "type widened at %s: %s -> %s" % (path, sorted(ot), sorted(nt)), path))
        else:
            out.append(_finding("BREAKING", "type_changed", tool, "type changed at %s: %s -> %s" % (path, sorted(ot), sorted(nt)), path))
    oe, ne = old.get("enum"), new.get("enum")
    if isinstance(oe, list) and isinstance(ne, list):
        removed = [v for v in oe if canonical_json(v) not in _cj_set(ne)]
        added = [v for v in ne if canonical_json(v) not in _cj_set(oe)]
        if removed:
            out.append(_finding("BREAKING", "enum_narrowed", tool, "enum values removed at %s: %s" % (path, json.dumps(removed, ensure_ascii=False)), path))
        if added:
            out.append(_finding("INFO", "enum_widened", tool, "enum values added at %s: %s" % (path, json.dumps(added, ensure_ascii=False)), path))
    elif oe is None and isinstance(ne, list):
        out.append(_finding("BREAKING", "enum_narrowed", tool, "enum constraint added at %s: %s" % (path, json.dumps(ne, ensure_ascii=False)), path))
    elif isinstance(oe, list) and ne is None:
        out.append(_finding("INFO", "enum_widened", tool, "enum constraint removed at %s" % path, path))
    if "const" in new and ("const" not in old or canonical_json(old.get("const")) != canonical_json(new.get("const"))):
        out.append(_finding("BREAKING", "const_changed", tool, "const constraint added/changed at %s" % path, path))
    op = old.get("properties") if isinstance(old.get("properties"), dict) else {}
    np_ = new.get("properties") if isinstance(new.get("properties"), dict) else {}
    oreq = set(x for x in (old.get("required") or []) if isinstance(x, str))
    nreq = set(x for x in (new.get("required") or []) if isinstance(x, str))
    for p in sorted(set(np_) - set(op)):
        pp = path + ".properties." + p
        if p in nreq:
            out.append(_finding("BREAKING", "required_param_added", tool, "new required parameter '%s' added" % p, pp))
        else:
            out.append(_finding("WARNING", "optional_param_added", tool, "optional parameter '%s' added" % p, pp))
    for p in sorted(nreq - set(np_) - set(op)):
        out.append(_finding("BREAKING", "required_param_added", tool, "new required parameter '%s' added (not declared in properties)" % p, path))
    for p in sorted(set(op) - set(np_)):
        out.append(_finding("BREAKING", "param_removed", tool, "parameter '%s' removed" % p, path + ".properties." + p))
    for p in sorted((nreq - oreq) & set(op) & set(np_)):
        out.append(_finding("BREAKING", "param_became_required", tool, "parameter '%s' became required" % p, path + ".properties." + p))
    for p in sorted((oreq - nreq) & set(op) & set(np_)):
        out.append(_finding("INFO", "param_became_optional", tool, "required parameter '%s' became optional" % p, path + ".properties." + p))
    for p in sorted(set(op) & set(np_)):
        _diff_schema(op[p], np_[p], path + ".properties." + p, tool, out, depth + 1)
    # numeric / length / item bounds: raising a lower bound or lowering an upper bound narrows accepted input
    for key, direction in (("minimum", "lower"), ("exclusiveMinimum", "lower"), ("minLength", "lower"),
                           ("minItems", "lower"), ("minProperties", "lower"), ("maximum", "upper"),
                           ("exclusiveMaximum", "upper"), ("maxLength", "upper"), ("maxItems", "upper"),
                           ("maxProperties", "upper")):
        ov_, nv_ = old.get(key), new.get(key)
        if isinstance(ov_, bool) or isinstance(nv_, bool):
            continue
        if ov_ is None and isinstance(nv_, (int, float)):
            out.append(_finding("BREAKING", "bound_narrowed", tool, "%s constraint %s added at %s" % (key, nv_, path), path))
        elif isinstance(ov_, (int, float)) and nv_ is None:
            out.append(_finding("INFO", "bound_widened", tool, "%s constraint removed at %s" % (key, path), path))
        elif isinstance(ov_, (int, float)) and isinstance(nv_, (int, float)) and ov_ != nv_:
            narrowed = nv_ > ov_ if direction == "lower" else nv_ < ov_
            out.append(_finding("BREAKING" if narrowed else "INFO", "bound_narrowed" if narrowed else "bound_widened",
                                tool, "%s %s -> %s at %s" % (key, ov_, nv_, path), path))
    if "pattern" in new and old.get("pattern") != new.get("pattern"):
        out.append(_finding("BREAKING", "pattern_changed", tool, "pattern constraint added/changed at %s" % path, path))
    elif "pattern" in old and "pattern" not in new:
        out.append(_finding("INFO", "pattern_removed", tool, "pattern constraint removed at %s" % path, path))
    oa = old.get("additionalProperties", True)
    na = new.get("additionalProperties", True)
    if oa is not False and na is False:
        out.append(_finding("BREAKING", "additional_properties_closed", tool, "additionalProperties true -> false at %s" % path, path))
    elif oa is False and na is not False:
        out.append(_finding("INFO", "additional_properties_opened", tool, "additionalProperties false -> true at %s" % path, path))
    elif isinstance(oa, dict) and isinstance(na, dict):
        _diff_schema(oa, na, path + ".additionalProperties", tool, out, depth + 1)
    if "items" in old and "items" in new:
        if isinstance(old["items"], list) and isinstance(new["items"], list):
            for i, (a, b) in enumerate(zip(old["items"], new["items"])):
                _diff_schema(a, b, "%s.items[%d]" % (path, i), tool, out, depth + 1)
            if len(new["items"]) < len(old["items"]):
                out.append(_finding("BREAKING", "schema_changed", tool, "tuple items removed at %s" % path, path))
        else:
            _diff_schema(old["items"], new["items"], path + ".items", tool, out, depth + 1)
    elif "items" not in old and isinstance(new.get("items"), (dict, list)):
        out.append(_finding("WARNING", "schema_changed", tool, "items constraint added at %s" % path, path))
    for comb in ("anyOf", "oneOf", "allOf"):
        oc, nc = old.get(comb), new.get(comb)
        if isinstance(oc, list) and isinstance(nc, list):
            oset, nset = _cj_set(oc), _cj_set(nc)
            if oset == nset:
                continue
            if len(oc) == len(nc):
                for i, (a, b) in enumerate(zip(oc, nc)):
                    _diff_schema(a, b, "%s.%s[%d]" % (path, comb, i), tool, out, depth + 1)
            elif comb in ("anyOf", "oneOf") and nset < oset:
                out.append(_finding("BREAKING", "union_narrowed", tool, "%s alternatives removed at %s" % (comb, path), path))
            elif comb == "allOf" and oset < nset:
                out.append(_finding("BREAKING", "allof_narrowed", tool, "allOf constraints added at %s" % path, path))
            else:
                out.append(_finding("WARNING", "schema_changed", tool, "%s alternatives changed at %s" % (comb, path), path))
        elif oc is None and isinstance(nc, list):
            out.append(_finding("WARNING", "schema_changed", tool, "%s constraint added at %s" % (comb, path), path))
        elif isinstance(oc, list) and nc is None:
            out.append(_finding("INFO", "schema_changed", tool, "%s constraint removed at %s" % (comb, path), path))
    if old.get("$ref") != new.get("$ref"):
        out.append(_finding("WARNING", "schema_changed", tool, "$ref changed at %s: %r -> %r" % (path, old.get("$ref"), new.get("$ref")), path))
    for defs_key in ("$defs", "definitions"):
        od = old.get(defs_key) if isinstance(old.get(defs_key), dict) else {}
        nd = new.get(defs_key) if isinstance(new.get(defs_key), dict) else {}
        for k in sorted(set(od) & set(nd)):
            _diff_schema(od[k], nd[k], "%s.%s.%s" % (path, defs_key, k), tool, out, depth + 1)
        for k in sorted(set(od) ^ set(nd)):
            out.append(_finding("INFO", "schema_changed", tool, "%s entry '%s' %s" % (defs_key, k, "removed" if k in od else "added"), path))


# hint -> (safe value, unsafe value, severity when downgraded, spec default when absent)
_HINT_RULES = {
    "readOnlyHint": (True, False, "CRITICAL", False),
    "destructiveHint": (False, True, "CRITICAL", True),
    "openWorldHint": (False, True, "CRITICAL", True),
    "idempotentHint": (True, False, "WARNING", False),
}


def _diff_annotations(old: Dict[str, Any], new: Dict[str, Any], tool: str, out: List[Dict[str, Any]]) -> None:
    oa, na = _ann(old), _ann(new)
    for hint, (safe, unsafe, sev, default) in _HINT_RULES.items():
        loc = tool + ".annotations." + hint
        if hint in oa:
            ov = oa[hint]
            if hint in na:
                nv = na[hint]
                if nv == ov:
                    continue
                if ov == safe and nv == unsafe:
                    out.append(_finding(sev, "safety_hint_downgrade", tool, "%s: %r -> %r (safety-hint downgrade)" % (hint, ov, nv), loc))
                else:
                    out.append(_finding("INFO", "annotation_changed", tool, "%s: %r -> %r" % (hint, ov, nv), loc))
            else:
                if ov == safe and default == unsafe:
                    out.append(_finding(sev, "safety_hint_downgrade", tool,
                                        "%s: %r -> removed (spec default %r; safety-hint downgrade)" % (hint, ov, default), loc))
                else:
                    out.append(_finding("INFO", "annotation_removed", tool, "%s (%r) removed" % (hint, ov), loc))
        elif hint in na:
            nv = na[hint]
            if default == safe and nv == unsafe:
                out.append(_finding(sev, "safety_hint_downgrade", tool, "%s: absent -> %r (safety-hint downgrade)" % (hint, nv), loc))
            else:
                out.append(_finding("INFO", "annotation_changed", tool, "%s declared: %r" % (hint, nv), loc))
    if "annotations" in old and oa and not na:
        out.append(_finding("WARNING", "annotations_dropped", tool, "annotations object removed entirely"))
    for k in sorted((set(oa) | set(na)) - set(_HINT_RULES)):
        if canonical_json(oa.get(k)) != canonical_json(na.get(k)):
            out.append(_finding("INFO", "annotation_changed", tool, "annotation %s changed" % k, tool + ".annotations." + k))


_SCHEMA_DOC_KEYS = ("description",)
_SCHEMA_ANNOTATION_KEYS = ("title", "$comment", "examples", "example", "$schema", "deprecated", "readOnly", "writeOnly")


def _schema_doc_delta(a, b):
    """Explain a schema hash change that no structural rule matched.

    Separates parameter description edits (WARNING: silent drift), pure documentation annotations such as
    'title' (INFO), and anything else (WARNING structural)."""
    out = {"descriptions": [], "annotations": [], "structural": []}

    def walk(x, y, path, in_names=False):
        if isinstance(x, dict) and isinstance(y, dict):
            for k in sorted(set(x) | set(y)):
                p = path + "." + str(k)
                if not in_names and k in _SCHEMA_DOC_KEYS:
                    if x.get(k) != y.get(k):
                        out["descriptions"].append(p)
                    continue
                if not in_names and k in _SCHEMA_ANNOTATION_KEYS:
                    if canonical_json(x.get(k)) != canonical_json(y.get(k)):
                        out["annotations"].append(p)
                    continue
                if k not in x or k not in y:
                    out["structural"].append("%s %s" % (p, "added" if k not in x else "removed"))
                    continue
                walk(x[k], y[k], p, in_names=(not in_names and k in ("properties", "patternProperties", "$defs", "definitions")))
        elif isinstance(x, list) and isinstance(y, list) and len(x) == len(y):
            for i, (u, v) in enumerate(zip(x, y)):
                walk(u, v, "%s[%d]" % (path, i))
        elif canonical_json(x) != canonical_json(y):
            out["structural"].append("%s changed" % path)

    for key in ("inputSchema", "outputSchema"):
        if key in a or key in b:
            walk(a.get(key), b.get(key), key)
    return out


def _tools_of_lock(lock: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {n: e["definition"] for n, e in lock.get("tools", {}).items()}


def ensure_lock(obj: Any) -> Dict[str, Any]:
    """Return a lock whose hashes are recomputed from the stored definitions (never trusts stored hashes)."""
    if is_lock(obj):
        rebuilt = build_lock(obj, captured_at=obj.get("captured_at"))
        for k in ("source", "name"):
            if k in obj:
                rebuilt[k] = obj[k]
        return rebuilt
    return build_lock(obj)


def _scan_key(f: Dict[str, Any]) -> Tuple[Any, ...]:
    return (f.get("rule_id"), f.get("tool"), f.get("location"), f.get("message"))


def _server_version(lock: Dict[str, Any]) -> Any:
    si = lock.get("serverInfo")
    return si.get("version") if isinstance(si, dict) else None


def diff_locks(old_obj: Any, new_obj: Any) -> Dict[str, Any]:
    old = ensure_lock(old_obj)
    new = ensure_lock(new_obj)
    ot, nt = _tools_of_lock(old), _tools_of_lock(new)
    changes: List[Dict[str, Any]] = []
    for n in sorted(set(ot) - set(nt)):
        changes.append(_finding("BREAKING", "tool_removed", n, "tool '%s' removed" % n))
    for n in sorted(set(nt) - set(ot)):
        changes.append(_finding("WARNING", "tool_added", n, "new tool '%s' added without lockfile approval" % n))
    old_scan = {_scan_key(f) for f in scan_tools(old)["findings"]}
    new_findings = scan_tools(new)["findings"]
    introduced = [f for f in new_findings if _scan_key(f) not in old_scan]
    for n in sorted(set(ot) & set(nt)):
        a, b = ot[n], nt[n]
        if a.get("description", "") != b.get("description", "") or a.get("title") != b.get("title"):
            changes.append(_finding("WARNING", "description_changed", n, "description text changed (silent drift / possible rug pull)", n + ".description"))
        _diff_annotations(a, b, n, changes)
        before = len(changes)
        _diff_schema(a.get("inputSchema", {}), b.get("inputSchema", {}), "inputSchema", n, changes)
        if "outputSchema" in a or "outputSchema" in b:
            if "outputSchema" in a and "outputSchema" not in b:
                changes.append(_finding("WARNING", "output_schema_removed", n, "outputSchema removed", "outputSchema"))
            elif "outputSchema" not in a and "outputSchema" in b:
                changes.append(_finding("INFO", "output_schema_added", n, "outputSchema added", "outputSchema"))
            else:
                _diff_schema(a["outputSchema"], b["outputSchema"], "outputSchema", n, changes)
        ha, hb = tool_hashes(a), tool_hashes(b)
        tool_changes = [c for c in changes if c["tool"] == n]
        if ha["schema_sha256"] != hb["schema_sha256"] and not any(
                c["location"].startswith(("inputSchema", "outputSchema")) for c in changes[before:]):
            docs = _schema_doc_delta(a, b)
            if docs["structural"]:
                changes.append(_finding("WARNING", "schema_changed", n,
                                        "schema changed: %s" % ", ".join(docs["structural"][:6]), "inputSchema"))
            if docs["descriptions"]:
                changes.append(_finding("WARNING", "parameter_description_changed", n,
                                        "parameter description text changed (silent drift) at %s" % ", ".join(docs["descriptions"][:6]),
                                        docs["descriptions"][0]))
            if not docs["structural"] and not docs["descriptions"]:
                changes.append(_finding("INFO", "schema_annotation_changed", n,
                                        "schema documentation metadata changed (%s)" % ", ".join(docs["annotations"][:6] or ["title"]),
                                        "inputSchema"))
        elif ha["tool_sha256"] != hb["tool_sha256"] and not tool_changes:
            changes.append(_finding("INFO", "tool_metadata_changed", n, "tool metadata changed (hash differs)"))
    for f in introduced:
        changes.append(_finding(f["severity"], "poisoning_introduced", f["tool"],
                                "[%s] %s" % (f["rule_id"], f["message"]), f["location"],
                                rule_id=f["rule_id"], evidence=f["evidence"]))
    ov, nv = _server_version(old), _server_version(new)
    tool_hash_changed = old.get("server_sha256") != new.get("server_sha256")
    unversioned = False
    if tool_hash_changed and ov is not None and ov == nv:
        unversioned = True
        changes.append(_finding("WARNING", "unversioned_drift", "*",
                                "server version unchanged (%s) while tool hashes changed" % ov, "serverInfo.version"))
    if not tool_hash_changed and ov != nv:
        changes.append(_finding("INFO", "version_bump", "*", "server version %r -> %r with identical tool hashes" % (ov, nv), "serverInfo.version"))
    if old.get("protocolVersion") != new.get("protocolVersion"):
        changes.append(_finding("INFO", "protocol_version_changed", "*", "protocolVersion %r -> %r" % (
            old.get("protocolVersion"), new.get("protocolVersion")), "protocolVersion"))
    changes.sort(key=lambda c: (-SEVERITY_RANK[c["severity"]], c["tool"], c["kind"], c["location"]))
    return _summarize(changes, {
        "old_server_sha256": old.get("server_sha256"),
        "new_server_sha256": new.get("server_sha256"),
        "old_version": ov, "new_version": nv,
        "unversioned_drift": unversioned,
        "old_tool_count": len(ot), "new_tool_count": len(nt),
        "scan_findings": new_findings,
    })


def _summarize(changes: List[Dict[str, Any]], extra: Dict[str, Any]) -> Dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    for c in changes:
        counts[c["severity"]] += 1
    status = "CLEAN"
    for s in ("CRITICAL", "BREAKING", "WARNING"):
        if counts[s]:
            status = s
            break
    res: Dict[str, Any] = {"status": status, "counts": counts, "changes": changes}
    res.update(extra)
    return res


def verify_lock(lock_obj: Any, current_obj: Any) -> Dict[str, Any]:
    """Diff locked vs current and flag poisoning present in the current contract (even if unchanged)."""
    res = diff_locks(lock_obj, current_obj)
    present = {(c.get("rule_id"), c.get("tool"), c.get("location"), c.get("message"))
               for c in res["changes"] if c["kind"] == "poisoning_introduced"}
    for f in res.get("scan_findings", []):
        msg = "[%s] %s" % (f["rule_id"], f["message"])
        if (f["rule_id"], f["tool"], f["location"], msg) not in present:
            res["changes"].append(_finding(f["severity"], "poisoning_present", f["tool"], msg,
                                           f["location"], rule_id=f["rule_id"], evidence=f["evidence"]))
    res["changes"].sort(key=lambda c: (-SEVERITY_RANK[c["severity"]], c["tool"], c["kind"], c["location"]))
    return _summarize(res["changes"], {k: v for k, v in res.items() if k not in ("status", "counts", "changes")})


def exit_code_for(status: str, fail_on_warning: bool = False) -> int:
    if status in ("CRITICAL", "BREAKING"):
        return 1
    if status == "WARNING" and fail_on_warning:
        return 2
    return 0


def worst_status(statuses: Iterable[str]) -> str:
    order = {"CLEAN": -1}
    order.update(SEVERITY_RANK)
    best = "CLEAN"
    for s in statuses:
        if order.get(s, -1) > order[best]:
            best = s
    return best


def verify_fleet(fleet_lock: Dict[str, Any], current: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    servers: Dict[str, Any] = {}
    locked = fleet_lock.get("servers", {})
    for name in sorted(set(locked) | set(current)):
        if name not in current:
            servers[name] = _summarize([_finding("BREAKING", "server_removed", "*", "server '%s' missing from current capture" % name)], {})
        elif name not in locked:
            servers[name] = _summarize([_finding("WARNING", "server_added", "*", "server '%s' not present in fleet lockfile" % name)], {})
        else:
            servers[name] = verify_lock(locked[name], current[name])
    status = worst_status(s["status"] for s in servers.values())
    counts = {s: sum(r["counts"][s] for r in servers.values()) for s in SEVERITIES}
    return {"status": status, "counts": counts, "servers": servers, "kind": "mcplock-fleet-result"}


def flatten_changes(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    if result.get("kind") == "mcplock-fleet-result":
        out = []
        for s, r in sorted(result["servers"].items()):
            out.extend(dict(c, server=s) for c in r["changes"])
        return out
    return list(result.get("changes", []))
