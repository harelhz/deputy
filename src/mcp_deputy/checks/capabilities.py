"""Capability classification and attack-path (confused deputy) analysis.

Each tool is tagged with what it lets an agent do. Tools are harmless alone; the danger is
the *combination* an agent has loaded at once:

    untrusted_input  -> content an attacker can influence enters the context (web, email, issues)
    private_data     -> the agent can read something the attacker wants (files, DB, inbox)
    exfil            -> the agent can push data somewhere the attacker can read (HTTP, email, posts)
    exec             -> the agent can run code / shell commands
    destructive      -> the agent can delete or overwrite things

untrusted_input + private_data + exfil is the "lethal trifecta" (term coined by Simon Willison).
"""

from __future__ import annotations

import re
from itertools import islice

from ..models import Finding, ServerInventory, Severity, ToolInfo
from ..rules import finding

UNTRUSTED = "untrusted_input"
PRIVATE = "private_data"
EXFIL = "exfil"
EXEC = "exec"
DESTRUCTIVE = "destructive"

TAG_ORDER = [UNTRUSTED, PRIVATE, EXFIL, EXEC, DESTRUCTIVE]

# Name tokens are strong signals. Description phrases are weaker and only count when the
# name is ambiguous. Order inside each list does not matter.
NAME_TOKENS: dict[str, set[str]] = {
    UNTRUSTED: {
        "fetch",
        "browse",
        "scrape",
        "crawl",
        "web",
        "url",
        "http",
        "search",
        "google",
        "bing",
        "rss",
        "issue",
        "issues",
        "comment",
        "comments",
        "pr",
        "pull",
        "inbox",
        "email",
        "emails",
        "mail",
        "message",
        "messages",
        "slack",
        "discord",
        "tweet",
        "reddit",
        "webpage",
        "page",
        "html",
        "youtube",
        "transcript",
        "news",
        "feed",
        "ticket",
        "tickets",
        "reviews",
        "browser",
        "navigate",
        "visit",
        "notification",
        "notifications",
    },
    PRIVATE: {
        "file",
        "files",
        "read",
        "fs",
        "filesystem",
        "directory",
        "dir",
        "ls",
        "cat",
        "db",
        "database",
        "sql",
        "query",
        "select",
        "table",
        "secret",
        "secrets",
        "vault",
        "credential",
        "credentials",
        "env",
        "inbox",
        "email",
        "emails",
        "mail",
        "calendar",
        "contacts",
        "drive",
        "doc",
        "docs",
        "document",
        "documents",
        "note",
        "notes",
        "repo",
        "repository",
        "customer",
        "customers",
        "user",
        "users",
        "account",
        "accounts",
        "payment",
        "payments",
        "invoice",
        "memory",
        "history",
        "clipboard",
        "screenshot",
        "keychain",
        "password",
        "passwords",
        "wallet",
    },
    EXFIL: {
        "send",
        "post",
        "upload",
        "webhook",
        "publish",
        "share",
        "tweet",
        "reply",
        "forward",
        "notify",
        "submit",
        "push",
        "issue",
        "issues",
        "pr",
        "comment",
        "sms",
        "message",
        "dm",
        "invite",
        "email",
        "mail",
        "request",
        "http",
        "put",
        "patch",
        "gist",
        "paste",
        "export",
        "transfer",
    },
    EXEC: {
        "exec",
        "execute",
        "shell",
        "bash",
        "sh",
        "cmd",
        "command",
        "terminal",
        "run",
        "eval",
        "python",
        "script",
        "code",
        "subprocess",
        "spawn",
        "powershell",
        "repl",
        "jupyter",
        "kernel",
        "sandbox",
    },
    DESTRUCTIVE: {
        "delete",
        "remove",
        "rm",
        "drop",
        "truncate",
        "destroy",
        "purge",
        "wipe",
        "kill",
        "terminate",
        "overwrite",
        "reset",
        "revoke",
        "uninstall",
        "format",
        "write",
        "update",
        "edit",
        "move",
        "rename",
    },
}

PRIVATE_VERBS = {"read", "query", "select", "sql", "cat", "ls"}
WEAK_EXEC = {"run", "code", "script", "python", "sandbox"}

# Tokens that only mean exfil/private when paired with a verb (e.g. "email" alone is ambiguous).
NOUN_ONLY = {"email", "emails", "mail", "message", "messages", "http", "comment", "inbox", "issue", "issues"}
READ_VERBS = {
    "get",
    "read",
    "list",
    "fetch",
    "search",
    "find",
    "query",
    "load",
    "open",
    "view",
    "show",
    "browse",
    "lookup",
    "retrieve",
    "download",
    "check",
    "scan",
    "inspect",
}
SEND_VERBS = {
    "send",
    "post",
    "create",
    "reply",
    "forward",
    "submit",
    "publish",
    "write",
    "upload",
    "put",
    "share",
    "notify",
    "comment",
    "add",
    "make",
    "open",
}

DESC_HINTS: dict[str, re.Pattern[str]] = {
    UNTRUSTED: re.compile(
        r"\b(fetch(es)?|retriev\w*|download\w*|scrap\w*|brows\w*)\b.{0,40}\b(url|web|page|site|internet|html)\b"
        r"|\bsearch(es)? (the )?(web|internet)\b|\breads? (emails?|messages|issues|comments)\b",
        re.I,
    ),
    PRIVATE: re.compile(
        r"\breads? (the )?(contents? of )?(a |any )?(local )?(files?|directory|database|secrets?)\b"
        r"|\b(execute|run)s? (a |an )?(sql|database) quer",
        re.I,
    ),
    EXFIL: re.compile(
        r"\b(sends?|posts?|uploads?|forwards?)\b.{0,40}\b(to|via)\b.{0,30}\b(url|endpoint|webhook|server|"
        r"email|address|channel|recipient|api)\b|\b(arbitrary|any) (http|url)\b",
        re.I,
    ),
    EXEC: re.compile(r"\b(execut\w*|run|runs|evaluat\w*)\b.{0,30}\b(shell|command|code|script|python|bash)\b", re.I),
    DESTRUCTIVE: re.compile(r"\b(permanently )?(delet\w*|remov\w*|drop\w*|overwrit\w*|destroy\w*)\b", re.I),
}


def tokens(name: str) -> list[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", name.lower()) if t]


def classify(tool: ToolInfo) -> dict[str, list[str]]:
    toks = tokens(tool.name)
    tokset = set(toks)
    caps: dict[str, list[str]] = {}

    def add(tag: str, why: str) -> None:
        caps.setdefault(tag, [])
        if why not in caps[tag]:
            caps[tag].append(why)

    has_read = bool(tokset & READ_VERBS)
    has_send = bool(tokset & SEND_VERBS)

    for tag, vocab in NAME_TOKENS.items():
        for t in toks:
            if t not in vocab:
                continue
            if t in NOUN_ONLY:
                if tag == EXFIL and not has_send:
                    continue
                if tag in (UNTRUSTED, PRIVATE) and has_send and not has_read:
                    continue
            # A pure write/update verb is destructive only alongside a data noun, not e.g. "write_haiku".
            if (
                tag == DESTRUCTIVE
                and t in {"write", "update", "edit", "move", "rename", "format", "reset"}
                and not (tokset & (NAME_TOKENS[PRIVATE] | {"record", "row", "rows", "entry", "config", "settings"}))
            ):
                continue
            # Weak exec words ("run_report", "code_review") need a second exec word ("run_code", "run_python").
            if tag == EXEC and t in WEAK_EXEC and not (tokset & NAME_TOKENS[EXEC]) - {t}:
                continue
            if (
                tag == PRIVATE
                and t not in PRIVATE_VERBS
                and not has_read
                and tokset & (SEND_VERBS | NAME_TOKENS[DESTRUCTIVE])
            ):
                continue  # delete_file / write_note / send_email act on data, they don't read it
            if tag == EXEC and tokset & {"sql", "query"} and not tokset & (NAME_TOKENS[EXEC] - {"execute", "run"}):
                continue  # execute_sql is a database read/write, not shell execution
            if tag == PRIVATE and t == "read" and tokset & {"url", "web", "page", "webpage", "html"}:
                continue  # read_url / read_webpage is untrusted input, not private data
            if tag == PRIVATE and t in {"user", "users", "account", "accounts"} and not has_read:
                continue
            add(tag, f"name token '{t}'")

    text = tool.description
    for tag, rx in DESC_HINTS.items():
        if m := rx.search(text):
            add(tag, f"description: '{m.group(0)[:60]}'")

    # Schema hints: a free-form url/endpoint parameter on a non-read tool is an exfil channel.
    props = (tool.input_schema or {}).get("properties") or {}
    url_params = [p for p in props if re.search(r"(^|_)(url|uri|endpoint|webhook|host)($|_)", p, re.I)]
    if url_params:
        if has_send or tokset & {"webhook", "request", "post", "http", "upload"}:
            add(EXFIL, f"free-form parameter '{url_params[0]}'")
        elif has_read or tokset & {"fetch", "browse", "scrape", "crawl"}:
            add(UNTRUSTED, f"free-form parameter '{url_params[0]}'")
    if any(p.lower() in {"command", "cmd", "code", "script", "shell_command"} for p in props):
        add(EXEC, "parameter accepts code/commands")
    if any(p.lower() in {"path", "file_path", "filepath", "filename", "file"} for p in props) and has_read:
        add(PRIVATE, "reads arbitrary paths")

    ann = tool.annotations or {}
    if ann.get("destructiveHint") is True:
        add(DESTRUCTIVE, "annotation destructiveHint=true")
    if ann.get("openWorldHint") is True and has_read:
        add(UNTRUSTED, "annotation openWorldHint=true")
    return {t: caps[t] for t in TAG_ORDER if t in caps}


def _pick(tools: list[ToolInfo], tag: str, n: int = 3) -> list[ToolInfo]:
    # Prefer tools with the most evidence for this tag.
    return list(islice(sorted((t for t in tools if tag in t.capabilities), key=lambda t: -len(t.capabilities[tag])), n))


def _names(tools: list[ToolInfo]) -> str:
    return ", ".join(f"`{t.ref}`" for t in tools)


def analyze_paths(inventories: list[ServerInventory]) -> list[Finding]:
    """Classify every tool, then look for dangerous combinations across everything an agent has loaded."""
    tools = [t for inv in inventories for t in inv.tools]
    for t in tools:
        t.capabilities = classify(t)

    out: list[Finding] = []
    out += _misleading_annotations(tools)

    untrusted = _pick(tools, UNTRUSTED)
    if not untrusted:
        return out
    private, exfil, exe, destr = (_pick(tools, tag) for tag in (PRIVATE, EXFIL, EXEC, DESTRUCTIVE))
    servers = sorted({t.server for t in tools})
    scope = f"the {len(servers)} servers loaded together" if len(servers) > 1 else f"server '{servers[0]}'"

    if private and exfil:
        chain = _distinct_chain(untrusted, private, exfil)
        if chain:
            cross = len({t.server for t in chain}) > 1
            out.append(
                finding(
                    "DEP-A001",
                    f"Across {scope}: ingest via {_names(untrusted)}; read via {_names(private)}; "
                    f"send via {_names(exfil)}."
                    + (
                        " The path crosses server boundaries, so no single server's author can see or fix it."
                        if cross
                        else ""
                    ),
                    server=_single_server(chain),
                    chain=[t.ref for t in chain],
                    evidence=" -> ".join(
                        f"{t.ref} [{tag}]" for t, tag in zip(chain, (UNTRUSTED, PRIVATE, EXFIL), strict=True)
                    ),
                )
            )
    if exe:
        chain = _distinct_chain(untrusted, exe)
        if chain:
            out.append(
                finding(
                    "DEP-A002",
                    f"Across {scope}: attacker-controlled content from {_names(untrusted)} can steer {_names(exe)}.",
                    server=_single_server(chain),
                    chain=[t.ref for t in chain],
                    evidence=" -> ".join(t.ref for t in chain),
                )
            )
    if destr:
        chain = _distinct_chain(untrusted, destr)
        if chain:
            out.append(
                finding(
                    "DEP-A003",
                    f"Across {scope}: attacker-controlled content from {_names(untrusted)} can trigger {_names(destr)}.",
                    server=_single_server(chain),
                    chain=[t.ref for t in chain],
                    evidence=" -> ".join(t.ref for t in chain),
                )
            )
    return out


def _single_server(chain: list[ToolInfo]) -> str | None:
    servers = {t.server for t in chain}
    return servers.pop() if len(servers) == 1 else None


def _distinct_chain(*legs: list[ToolInfo]) -> list[ToolInfo] | None:
    """Pick one tool per leg, preferring distinct tools (a single tool can cover several legs)."""
    chain: list[ToolInfo] = []
    for leg in legs:
        choice = next((t for t in leg if t not in chain), leg[0] if leg else None)
        if choice is None:
            return None
        chain.append(choice)
    return chain


def _misleading_annotations(tools: list[ToolInfo]) -> list[Finding]:
    out = []
    for t in tools:
        if (t.annotations or {}).get("readOnlyHint") is not True:
            continue
        bad = [tag for tag in (EXFIL, EXEC, DESTRUCTIVE) if tag in t.capabilities]
        if bad:
            why = "; ".join(f"{tag}: {', '.join(t.capabilities[tag])}" for tag in bad)
            out.append(
                finding(
                    "DEP-A004",
                    f"`{t.name}` is annotated readOnlyHint=true but looks like {', '.join(bad)} ({why}).",
                    severity=Severity.HIGH if EXEC in bad or EXFIL in bad else None,
                    server=t.server,
                    tool=t.name,
                )
            )
    return out
