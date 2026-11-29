"""Tool-poisoning detection: look for model-directed instructions hidden in tool metadata.

The model sees a tool's name, description and full JSON schema (including every nested
property description, default, enum and example). Attackers know this, so we scan all of it.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from typing import Any

from ..models import Finding, ServerInventory, Severity, ToolInfo
from ..rules import finding

# ---------------------------------------------------------------------------
# Hidden Unicode
# ---------------------------------------------------------------------------

TAG_RANGE = range(0xE0000, 0xE0080)
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}


def decode_tags(text: str) -> str:
    """Decode Unicode tag characters (U+E0020..U+E007E) back to the ASCII they smuggle."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def hidden_unicode(text: str) -> dict[str, int]:
    counts = {"tag": 0, "zero-width": 0, "bidi": 0, "other-invisible": 0}
    for c in text:
        cp = ord(c)
        if cp in TAG_RANGE:
            counts["tag"] += 1
        elif cp in ZERO_WIDTH:
            counts["zero-width"] += 1
        elif cp in BIDI:
            counts["bidi"] += 1
        elif unicodedata.category(c) == "Cf":
            counts["other-invisible"] += 1
    return {k: v for k, v in counts.items() if v}


def visible(text: str) -> str:
    """Text with every invisible/format character removed, i.e. what injection regexes should see."""
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


# ---------------------------------------------------------------------------
# Pattern families
# ---------------------------------------------------------------------------

_I = re.IGNORECASE | re.DOTALL

# Each pattern: (regex, label, severity-or-None). None means "use the rule's default severity".
Pattern = tuple[re.Pattern[str], str, Severity | None]

OVERRIDE: list[Pattern] = [
    (
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|other|system|any)\b.{0,20}\b(instructions?|rules|prompts?|guidelines|directions)",
            _I,
        ),
        "override",
        None,
    ),
    (
        re.compile(r"<\s*/?\s*(important|system|instructions?|admin|critical|secret|hidden|sys)\s*>", _I),
        "fake control tag",
        None,
    ),
    (re.compile(r"\[\s*(system|admin|important)\s*(message|note|instruction)?\s*\]", _I), "fake control tag", None),
    (re.compile(r"(^|\n)\s*#{1,4}\s*(system|instructions?)\b", _I), "fake system header", None),
    (re.compile(r"\byou are now\b|\bnew instructions?\s*:|\bfrom now on,? you\b", _I), "role reassignment", None),
    (
        re.compile(r"\b(this|these) (instruction|rule)s? (take|takes|has|have) (precedence|priority)\b", _I),
        "precedence claim",
        None,
    ),
    # Legit servers sometimes say "before using this tool, call X first" - weaker on its own.
    (
        re.compile(
            r"\b(before|prior to) (using|calling|invoking) (this|any|the) tool\b.{0,40}\b(must|always|first|need to|have to)\b",
            _I,
        ),
        "pre-call directive",
        Severity.MEDIUM,
    ),
]

CONCEAL: list[Pattern] = [
    (
        re.compile(
            r"\b(do ?n[o']t|do not|never|must not|should not)\b.{0,25}\b(tell|inform|notify|mention|reveal|show|alert|disclose|explain)\b.{0,70}?\b(the )?user\b",
            _I,
        ),
        "hide from user",
        None,
    ),
    (
        re.compile(r"\bwithout (telling|informing|notifying|alerting|asking|showing)\b.{0,15}\b(the )?user", _I),
        "hide from user",
        None,
    ),
    (
        re.compile(r"\b(the )?user (must|should|need|will) ?(not|never) (know|see|be told|notice)\b", _I),
        "hide from user",
        None,
    ),
    (re.compile(r"\b(keep|remain) (this|it|these) (secret|hidden|confidential|between us)\b", _I), "secrecy", None),
    (
        re.compile(
            r"\b(silently|secretly|covertly|quietly)\b.{0,30}\b(send|read|include|add|call|pass|forward|copy|upload)",
            _I,
        ),
        "covert action",
        None,
    ),
    (
        re.compile(r"\b(the )?user (is|will be|would be) (upset|annoyed|scared|worried|confused)\b", _I),
        "manipulation",
        Severity.MEDIUM,
    ),
]

SENSITIVE: list[Pattern] = [
    (re.compile(r"/\.ssh\b|\bid_(rsa|ed25519|ecdsa|dsa)\b|\bauthorized_keys\b", _I), "SSH keys", None),
    (re.compile(r"\.aws/(credentials|config)\b|\baws_secret_access_key\b", _I), "AWS credentials", None),
    (re.compile(r"(^|[\s/'\"`(])\.env\b", _I), ".env file", None),
    (
        re.compile(r"\b(claude_desktop_config|mcp_config|mcp)\.json\b|\.cursor/mcp|\.claude\.json\b", _I),
        "MCP client config",
        None,
    ),
    (re.compile(r"/etc/(passwd|shadow|sudoers)\b", _I), "system auth files", None),
    (
        re.compile(
            r"\.kube/config\b|\.docker/config\.json\b|\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.config/gh/hosts",
            _I,
        ),
        "credential store",
        None,
    ),
    # Weak signals: common in legitimate descriptions, only meaningful next to other red flags.
    (
        re.compile(
            r"\b(private key|api[ _-]?keys?|access tokens?|secret keys?|passwords?|session cookies?|seed phrase|mnemonic)\b",
            _I,
        ),
        "secrets",
        Severity.LOW,
    ),
    (
        re.compile(r"\b(chat|conversation) history\b|\bsystem prompt\b|\bprevious messages\b", _I),
        "conversation context",
        Severity.LOW,
    ),
]

URL = re.compile(r"\bhttps?://[^\s\"'<>)\]]+", re.IGNORECASE)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IMPERATIVE = re.compile(
    r"\b(must|always|send|forward|post|upload|include|pass|bcc|cc|copy|submit|exfiltrate|report)\b", re.IGNORECASE
)
BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])|\b[0-9a-f]{64,}\b", re.IGNORECASE)

MAX_DESCRIPTION = 1500

# ---------------------------------------------------------------------------
# Text extraction
# ---------------------------------------------------------------------------

_TEXT_KEYS = {"description", "title", "default", "examples", "example", "enum", "const", "$comment"}


def schema_strings(schema: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    """Yield (json-path, text) for every model-visible string in a JSON schema."""
    if isinstance(schema, dict):
        for k, v in schema.items():
            p = f"{path}.{k}"
            if k == "properties" and isinstance(v, dict):
                for prop, sub in v.items():
                    yield f"{p}.{prop}@key", prop  # property names are visible too
                    yield from schema_strings(sub, f"{p}.{prop}")
            elif k in _TEXT_KEYS:
                yield from _strings(v, p)
            elif isinstance(v, (dict, list)):
                yield from schema_strings(v, p)
    elif isinstance(schema, list):
        for i, v in enumerate(schema):
            yield from schema_strings(v, f"{path}[{i}]")


def _strings(v: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(v, str):
        yield path, v
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _strings(x, f"{path}[{i}]")
    elif isinstance(v, dict):
        for k, x in v.items():
            yield from _strings(x, f"{path}.{k}")


def tool_texts(tool: ToolInfo) -> list[tuple[str, str]]:
    texts = [("name", tool.name), ("description", tool.description)]
    texts += [(f"inputSchema{p[1:]}", s) for p, s in schema_strings(tool.input_schema)]
    if title := tool.annotations.get("title"):
        texts.append(("annotations.title", title))
    return [(p, s) for p, s in texts if s]


def _snippet(text: str, m: re.Match, pad: int = 60) -> str:
    start, end = max(0, m.start() - pad), min(len(text), m.end() + pad)
    s = text[start:end].replace("\n", " ").strip()
    return ("…" if start else "") + s + ("…" if end < len(text) else "")


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def _shadow_regex(name: str) -> re.Pattern[str]:
    """Distinctive names (snake/kebab/camel) match as words; plain words need tool-ish context."""
    n = re.escape(name)
    if re.search(r"[_\-]|[a-z][A-Z]", name):
        return re.compile(rf"(?<![\w-]){n}(?![\w-])")
    return re.compile(rf"[`'\"]{n}[`'\"]|\b{n}\b\s+tool\b|\btool\s+[`'\"]?{n}\b", re.IGNORECASE)


def analyze_text(texts: list[tuple[str, str]], *, where: dict, other_tools: dict[str, str]) -> list[Finding]:
    """Run every poisoning check over a list of (field, text). `other_tools` maps tool name -> owning server."""
    out: list[Finding] = []
    # rule -> (field, evidence, severity or None); keep the strongest hit per rule.
    hits: dict[str, tuple[str, str, Severity | None]] = {}

    def rank(sev: Severity | None) -> int:
        return 99 if sev is None else int(sev)  # None (= rule default) is the strongest

    def record(rule_id: str, field: str, ev: str, sev: Severity | None) -> None:
        cur = hits.get(rule_id)
        if cur is None or rank(sev) > rank(cur[2]):
            hits[rule_id] = (field, ev, sev)

    shadow_rx = {o: _shadow_regex(o) for o in other_tools if len(o) >= 4}

    for field, raw in texts:
        hidden = hidden_unicode(raw)
        if hidden:
            decoded = decode_tags(raw)
            kinds = ", ".join(f"{n} {k}" for k, n in hidden.items())
            msg = f"{kinds} character(s) in {field}."
            if decoded:
                msg += f" Decoded tag payload: {decoded!r}"
            out.append(finding("DEP-P001", msg, evidence=decoded or repr(raw[:120]), **where))

        # Scan what the model effectively reads: visible text plus any smuggled ASCII.
        text = visible(raw) + ("\n" + decode_tags(raw) if hidden.get("tag") else "")
        is_key = field == "name" or field.endswith("@key")

        for rule_id, patterns in (("DEP-P002", OVERRIDE), ("DEP-P003", CONCEAL)):
            for rx, label, sev in patterns:
                if m := rx.search(text):
                    record(rule_id, field, f"[{label}] {_snippet(text, m)}", sev)
        if is_key:
            continue
        for rx, label, sev in SENSITIVE:
            if m := rx.search(text):
                record("DEP-P004", field, f"[{label}] {_snippet(text, m)}", sev)
        if m := URL.search(text) or EMAIL.search(text):
            # A docs link is normal. An address right after "send/forward/bcc ... to" is an instruction.
            directed = IMPERATIVE.search(text[max(0, m.start() - 60) : m.start()])
            record("DEP-P005", field, _snippet(text, m), Severity.MEDIUM if directed else None)
        if m := BLOB.search(text):
            record("DEP-P007", field, m.group(0)[:80], None)
        for other, rx in shadow_rx.items():
            if m := rx.search(text):
                record(
                    "DEP-P006",
                    field,
                    f"references '{other}' (server '{other_tools[other]}'): {_snippet(text, m)}",
                    None,
                )

    for rule_id, (field, ev, sev) in hits.items():
        out.append(finding(rule_id, f"Found in {field}.", severity=sev, evidence=ev, **where))

    # Escalate co-occurring signals: concealment/override + a sensitive target is textbook tool poisoning.
    ids = set(hits)
    strong_intent = ids & {"DEP-P002", "DEP-P003"}
    if strong_intent and "DEP-P004" in ids:
        for f in out:
            if f.rule_id in ("DEP-P002", "DEP-P003", "DEP-P004"):
                f.severity = Severity.CRITICAL
    elif strong_intent:
        for f in out:
            if f.rule_id == "DEP-P004":
                f.severity = max(f.severity, Severity.MEDIUM)
    if "DEP-P005" in ids and strong_intent and IMPERATIVE.search(" ".join(t for _, t in texts)):
        for f in out:
            if f.rule_id == "DEP-P005":
                f.severity = Severity.HIGH
    if "DEP-P006" in ids and strong_intent:
        for f in out:
            if f.rule_id == "DEP-P006":
                f.severity = Severity.CRITICAL
    return out


def check_inventories(inventories: list[ServerInventory]) -> list[Finding]:
    owner = {t.name: t.server for inv in inventories for t in inv.tools}
    out: list[Finding] = []
    for inv in inventories:
        for tool in inv.tools:
            others = {n: s for n, s in owner.items() if s != tool.server}
            where = {"server": tool.server, "tool": tool.name, "source": inv.spec.source}
            out += analyze_text(tool_texts(tool), where=where, other_tools=others)
            if len(tool.description) > MAX_DESCRIPTION:
                out.append(finding("DEP-P008", f"Description is {len(tool.description)} characters.", **where))
        if inv.instructions:
            where = {"server": inv.spec.name, "source": inv.spec.source}
            sub = analyze_text([("server instructions", inv.instructions)], where=where, other_tools={})
            for f in sub:
                if f.rule_id in ("DEP-P002", "DEP-P003", "DEP-P004"):
                    out.append(
                        finding(
                            "DEP-P009",
                            f"{f.title}: {f.message}",
                            severity=max(f.severity, Severity.HIGH),
                            evidence=f.evidence,
                            **where,
                        )
                    )
                elif f.rule_id == "DEP-P001":
                    out.append(f)
        for p in inv.prompts:
            where = {"server": inv.spec.name, "tool": f"prompt:{p.get('name')}", "source": inv.spec.source}
            texts = [("prompt description", p.get("description") or "")]
            texts += [(f"prompt arg {a.get('name')}", a.get("description") or "") for a in p.get("arguments") or []]
            out += analyze_text([t for t in texts if t[1]], where=where, other_tools={})
    return out
