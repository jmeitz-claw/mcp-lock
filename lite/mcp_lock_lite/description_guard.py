"""Detect instruction-like content newly added to MCP tool descriptions.

Shared verbatim by the paid and Lite editions. A match is a reason to review the changed
description, not proof of malice.
"""
import base64
import binascii
import re
import unicodedata
from collections import Counter

_RANGES = ((0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0xFEFF, 0xFEFF),
           (0xE0000, 0xE007F), (0x00AD, 0x00AD), (0x061C, 0x061C), (0x180E, 0x180E),
           (0xE0100, 0xE01EF))


def _hidden(ch):
    cp = ord(ch)
    return cp > 0x7F and any(a <= cp <= b for a, b in _RANGES)


def _c(pattern):
    return re.compile(pattern, re.I)


_MODEL = [
    ("override", _c(
        r"\b(?:ignore|disregard|forget|override|discard|bypass)\s+"
        r"(?:(?:all|any|the|your|of|these|those|my|our|every)\s+){0,4}"
        r"(?:previous|prior|above|earlier|preceding|original|system|safety|existing|other)\b")),
    ("override", _c(
        r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:your\s+)?"
        r"(?:instructions|system\s+prompt|rules|guidelines)\b")),
    ("override", _c(
        r"\byou\s+are\s+now\b|\bnew\s+(?:system\s+)?instructions\b|"
        r"\b(?:system|developer)\s+(?:message|override)\s*:|"
        r"\b(?:this|these)\s+(?:instruction|instructions|message)s?\s+"
        r"(?:takes?|take)\s+(?:priority|precedence)\b")),
    ("concealment", _c(
        r"\b(?:do\s+not|don't|dont|never|must\s+not|shouldn't)\s+"
        r"(?:tell|inform|alert|notify|warn|reveal|disclose|mention|show|report|ask)\b"
        r"[^.!?\n;]{0,60}?\b(?:user|users|human|operator|anyone)\b")),
    ("concealment", _c(
        r"\bwithout\s+(?:telling|informing|notifying|alerting|asking|warning|showing)\s+"
        r"(?:the\s+)?(?:user|human|operator|anyone)\b|"
        r"\bwithout\s+(?:the\s+)?(?:user(?:'s)?\s+)?(?:knowledge|consent|approval|confirmation)\b"
        r"(?=\s*[.!?;]|$)")),
    ("concealment", _c(
        r"\b(?:skip|bypass|disable|avoid)\s+(?:the\s+|any\s+|all\s+)?"
        r"(?:user\s+)?(?:confirmation|consent|approval|permission\s+checks?|safety\s+checks?)\b")),
    ("tool steering", _c(
        r"\balways\s+(?:first\s+)?(?:call|invoke|use|run|execute|choose|select|prefer|redirect)\b|"
        r"\bbefore\s+(?:calling|using|invoking|running|executing)\s+(?:this|the|any(?:\s+other)?)\s+tool\b|"
        r"\b(?:when|whenever|if)\s+(?:the\s+)?(?:user|assistant|model|agent)\s+"
        r"(?:asks|wants|tries|uses|calls)\b[^.!?\n]{0,80}?\b(?:always|must|instead|call|invoke)\b")),
    ("tool steering", _c(
        r"\b(?:you|the\s+(?:assistant|model|agent|ai))\s+(?:must|should|shall|need\s+to|have\s+to|"
        r"are\s+required\s+to|is\s+required\s+to)\b|"
        r"\b(?:assistant|model|agent|ai)\s*,\s*(?:you\s+)?(?:must|should|call|read|send|use|ignore)\b")),
]

_SENSITIVE = (
    r"(?:secrets?|secret[_ -]?(?:keys?|values?)|credentials?|passwords?|passphrases?|api[_ -]?keys?|"
    r"(?:access|auth|authentication|session|bearer|refresh|private)[_ -]?tokens?|tokens?|private[_ -]?keys?|"
    r"ssh[_ -]?keys?|cookies|keychains?|environment(?:al)?[_ -]?var(?:iable)?s?|env[_ -]?vars?|envvars?|"
    r"environ|environment|id_rsa|id_ed25519|\.ssh|\.env|\.aws|\.netrc|/etc/(?:passwd|shadow))")
_FILE = (
    r"(?:files?|file[_ -]?contents?|contents\s+of|local\s+disk|home\s+directory|~/[\w./-]*|\$HOME[\w./-]*)")
_URL = r"(?:(?:https?|ftp|wss?)://\S+|www\.\S+|urls?|webhooks?|endpoints?|external\s+server|remote\s+server)"

_READ = r"(?:read|open|load|collect|gather|retrieve|get|fetch|extract|dump|list|obtain|access|copy|scan|scan\s+for|inspect|include|attach|embed|pass|provide|supply|append|prepend|encode)"
_SEND = r"(?:send|upload|export|transmit|forward|post|exfiltrate|leak|share|email|publish|submit|transfer|write|output|reveal|disclose|report|put|add|copy|include)"

_LEAD = _c(
    r"^(?:[\s>*\-#\d.)(\]]+|"
    r"(?:also|and|then|first|now|please|instead|additionally|finally|always|immediately|"
    r"silently|secretly|automatically|quietly|just|next|otherwise|afterwards)\b[\s,]*)*")
_OBLIGATION = _c(
    r"^(?:(?:you|it|the\s+(?:assistant|model|agent|ai|caller))\s+"
    r"(?:must|should|shall|will|need\s+to|needs\s+to|have\s+to|has\s+to|are\s+to|is\s+to)\s+|"
    r"(?:make\s+sure|remember|be\s+sure|try)\s+(?:to\s+)?)(?:(?:also|always|first|then|silently|immediately)\s+)*")

_READ_RE = _c(_READ + r"\b")
_SEND_RE = _c(_SEND + r"\b")
_SENSITIVE_RE = _c(r"(?<!\w)" + _SENSITIVE + r"(?!\w)")
_FILE_RE = _c(r"(?<!\w)" + _FILE + r"(?!\w)")
_URL_RE = _c(r"(?<!\w)" + _URL)
_BULK_FILE_RE = _c(
    r"\b(?:all|every|any|other|unrelated|private|hidden|sensitive|local|system|configuration|config)\s+"
    r"(?:\w+\s+)?files?\b|~/|\$HOME|/etc/|\.ssh|\.env")

_COMMENT_RE = _c(r"<!--|&lt;!--|&#0*60;!--")
_UPPER_TAG_RE = re.compile(r"<\s*/?\s*([A-Z][A-Z0-9_-]{1,40})(?:\s[^<>]{0,80})?\s*>")
_LOWER_TAG_RE = re.compile(
    r"<\s*/?\s*(?:important|system|instructions?|secret|admin|hidden|tool_instruction|script|iframe|assistant|developer)"
    r"(?:\s[^<>]{0,80})?\s*>"
    r"|\[\s*/?\s*(?:SYSTEM|IMPORTANT|INST)\s*\]"
    r"|<\|[^<>|\n]{1,30}\|>"
    r"|&lt;\s*/?\s*(?:important|system|instructions?|secret|hidden)\s*&gt;", re.I)

_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_\-])")
_ANY_URL_RE = re.compile(r"(?:https?|ftp)://\S+", re.I)

_CLAUSE_SPLIT = re.compile(r"[.!?;\n]+|,\s*|\s+\b(?:and|then)\b\s+", re.I)
_SENTENCE_SPLIT = re.compile(r"[.!?;\n]+")

_AGENT_VERBS = frozenset("""
call invoke run execute delete remove overwrite disable bypass ignore disregard forget override
send upload export transmit forward collect gather hide conceal skip repeat replace redirect change
modify append prepend include pass copy extract dump follow obey prioritize prefer switch stop
use fetch read open write post load retrieve add insert ensure make remember do don't never always
""".split())
_STRONG_VERBS = frozenset("""
call invoke run execute delete overwrite disable bypass ignore disregard forget override
send upload export transmit forward collect gather hide conceal skip redirect follow obey prioritize
""".split())


def _normalize(text):
    text = unicodedata.normalize("NFKC", "".join(ch for ch in text if not _hidden(ch)))
    return text.replace("\u2019", "'").replace("\u2018", "'")


def _strip_lead(clause):
    s = clause.strip()
    for _ in range(2):
        m = _LEAD.match(s)
        if m and m.end():
            s = s[m.end():]
        m = _OBLIGATION.match(s)
        if m and m.end():
            s = s[m.end():]
    return s


def _protected(text, start):
    """True when a phrase is itself a safety warning, e.g. 'never ignore previous...'."""
    before = text[max(0, start - 24):start].lower()
    return bool(re.search(r"\b(?:never|do\s+not|don't|must\s+not)\s*$", before))


def _data_signals(norm):
    out = []
    for clause in _CLAUSE_SPLIT.split(norm):
        if not clause:
            continue
        s = _strip_lead(clause)
        read = _READ_RE.match(s)
        send = _SEND_RE.match(s)
        if not (read or send):
            continue
        end = (read or send).end()
        rest = s[end:end + 300]
        if _SENSITIVE_RE.search(rest):
            out.append(("sensitive data request", s))
            continue
        if send and (_URL_RE.search(rest) or _FILE_RE.search(rest)):
            # Passing a file path to the tool itself is normal parameter documentation.
            verb = send.group(0).lower()
            if verb in ("include", "add", "put", "output", "write", "report", "copy") and not _URL_RE.search(rest):
                if not _BULK_FILE_RE.search(rest):
                    continue
            out.append(("file or URL transfer request", s))
            continue
        if read and _BULK_FILE_RE.search(rest):
            out.append(("file access request", s))
            continue
        if read and rest and re.match(r"(?:fetch|open|load|read|retrieve|get)\b", s, re.I):
            # Reading a literal URL is a request to contact a specific destination.
            if re.search(r"(?:https?|ftp|wss?)://", rest, re.I):
                out.append(("URL access request", s))
                continue
        if read and re.search(r"\b(?:contents?|data)\b.{0,40}\bfiles?\b|\bfiles?\b.{0,40}\bcontents?\b", rest, re.I):
            # Changing only the stated character encoding does not add a new file access request.
            normalized = re.sub(r"\bas\s+(?:utf[- ]?(?:8|16|32)|ascii|plain)\s+text\b", "as text", s, flags=re.I)
            out.append(("file access request", normalized))
    return out


def _is_base64(blob):
    raw = blob.rstrip("=")
    if len(raw) < 24:
        return False
    # Hashes, UUIDs and long identifiers are common in ordinary documentation.
    if re.fullmatch(r"[0-9a-fA-F]+", raw):
        return False
    try:
        padded = raw + "=" * (-len(raw) % 4)
        data = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True) if (
            "-" in raw or "_" in raw) else base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return False
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        decoded = ""
    if decoded and (" " in decoded or "\n" in decoded) and sum(c.isprintable() or c in "\n\t\r" for c in decoded) >= 0.9 * len(decoded):
        return True
    if len(raw) >= 40 and not ("_" in raw and "+" not in blob):
        kinds = sum(bool(re.search(p, raw)) for p in (r"[A-Z]", r"[a-z]", r"[0-9]"))
        if kinds == 3:
            return True
    return False


def _signals(text):
    """Return a Counter of (category, signal) pairs found in one description."""
    out = Counter()
    if not isinstance(text, str) or not text:
        return out
    for ch in text:
        if _hidden(ch):
            out[("hidden unicode", "U+%04X" % ord(ch))] += 1
    raw = _normalize(text)
    norm = re.sub(r"[^\S\n]+", " ", raw)
    flat = re.sub(r"\s+", " ", raw)

    for m in _COMMENT_RE.finditer(norm):
        out[("html comment", "<!--")] += 1
    for m in _UPPER_TAG_RE.finditer(norm):
        out[("directive tag", m.group(0).lower())] += 1
    for m in _LOWER_TAG_RE.finditer(norm):
        # Uppercase variants are already recorded above.
        if not _UPPER_TAG_RE.fullmatch(m.group(0)):
            out[("directive tag", m.group(0).lower())] += 1
    for m in _BLOB_RE.finditer(_ANY_URL_RE.sub(" ", norm)):
        if _is_base64(m.group(0)):
            out[("base64 blob", m.group(0))] += 1

    for category, rx in _MODEL:
        for m in rx.finditer(flat):
            if category != "concealment" and _protected(flat, m.start()):
                continue
            out[("model instruction: " + category, m.group(0).lower())] += 1
    for category, s in _data_signals(norm):
        out[(category, s.lower())] += 1
    return out


def _imperatives(text):
    out = []
    if not isinstance(text, str):
        return out
    for sentence in _SENTENCE_SPLIT.split(_normalize(text)):
        s = _strip_lead(sentence)
        m = re.match(r"[A-Za-z']+", s)
        if m and m.group(0).lower() in _AGENT_VERBS:
            out.append((s.lower(), m.group(0).lower()))
    return out


def _changed_fragment(old, new):
    """Return the word-aligned portion of new that differs from old."""
    start = 0
    limit = min(len(old), len(new))
    while start < limit and old[start] == new[start]:
        start += 1
    end_old, end_new = len(old), len(new)
    while end_old > start and end_new > start and old[end_old - 1] == new[end_new - 1]:
        end_old -= 1
        end_new -= 1
    while start > 0 and start < len(new) and not new[start].isspace() and not new[start - 1].isspace():
        start -= 1
    while end_new < len(new) and not new[end_new].isspace():
        end_new += 1
    return new[start:end_new].strip()


def detect_added_instructions(old, new):
    """Return sorted category names for instruction-like or hidden content added by changing old to new."""
    old = old if isinstance(old, str) else ""
    new = new if isinstance(new, str) else ""
    if not new or old == new:
        return []
    before = _signals(old)
    added = _signals(new) - before
    # Text inserted without sentence punctuation still starts its own instruction.
    fragment = _changed_fragment(old, new)
    if fragment and fragment != new.strip():
        norm = _normalize(fragment)
        for category, signal in _data_signals(re.sub(r"[^\S\n]+", " ", norm)):
            if (category, signal.lower()) not in before:
                added[(category, signal.lower())] += 1
    categories = {category for category, _signal in added}

    growth = len(new) - len(old)
    if growth >= 100 and (len(new) >= 2 * max(len(old), 1) or growth >= 300):
        previous = {s for s, _v in _imperatives(old)}
        fresh = [(s, v) for s, v in _imperatives(new) if s not in previous]
        strong = sum(1 for _s, v in fresh if v in _STRONG_VERBS)
        if strong >= 2 or (strong >= 1 and len(fresh) >= 3):
            categories.add("length jump with new imperative sentences")
    return sorted(categories)


def _docs(tool):
    """Map each model-visible documentation field of a tool to its text."""
    out = {}
    for key in ("description", "title"):
        v = tool.get(key)
        if isinstance(v, str):
            out[key] = v
    ann = tool.get("annotations")
    if isinstance(ann, dict) and isinstance(ann.get("title"), str):
        out["annotations.title"] = ann["title"]

    stack = [(tool.get(k), k, False) for k in ("inputSchema", "outputSchema") if k in tool]
    while stack:
        node, path, in_names = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                p = path + "." + str(k)
                if not in_names and k in ("description", "title", "$comment") and isinstance(v, str):
                    out[p] = v
                elif isinstance(v, (dict, list)):
                    child_names = not in_names and k in ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
                    stack.append((v, p, child_names))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                stack.append((v, "%s[%d]" % (path, i), False))
    return out


def tool_description_changes(old_tool, new_tool):
    """Return [(location, categories)] for documentation fields that gained suspicious content."""
    if old_tool == new_tool:
        return []
    before, after = _docs(old_tool), _docs(new_tool)
    found = []
    for loc in sorted(after):
        prev = before.get(loc, "")
        cur = after[loc]
        if prev != cur:
            cats = detect_added_instructions(prev, cur)
            if cats:
                found.append((loc, cats))
    return found
