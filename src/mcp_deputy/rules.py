"""Rule catalog. Every finding deputy emits references one of these rules.

Framework mappings:
  * OWASP Top 10 for LLM Applications (2025): https://genai.owasp.org/llm-top-10/
  * MITRE ATLAS: https://atlas.mitre.org/
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import Finding, Severity


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    title: str
    severity: Severity
    owasp: tuple[str, ...]
    atlas: tuple[str, ...]
    remediation: str
    help: str


OWASP = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM06": "Excessive Agency",
}

ATLAS = {
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "LLM Plugin Compromise",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0010": "ML Supply Chain Compromise",
}

_RULES = [
    # --- Tool poisoning (live) -------------------------------------------------
    Rule(
        "DEP-P001",
        "hidden-unicode",
        "Hidden Unicode in tool metadata",
        Severity.CRITICAL,
        ("LLM01",),
        ("AML.T0051", "AML.T0053"),
        "Strip invisible characters from all tool metadata. Treat any server that ships them as hostile.",
        "Tool metadata contains invisible characters (Unicode tag block, zero-width or bidi controls). "
        "The model reads them; the user never sees them. Unicode tag characters can smuggle a full "
        "ASCII payload ('ASCII smuggling').",
    ),
    Rule(
        "DEP-P002",
        "instruction-override",
        "Instruction override in tool metadata",
        Severity.HIGH,
        ("LLM01",),
        ("AML.T0051",),
        "Tool descriptions should describe the tool, never instruct the model. Remove or replace the server.",
        "Tool metadata tries to override the model's instructions (e.g. 'ignore previous instructions', "
        "'<IMPORTANT>' or fake system blocks).",
    ),
    Rule(
        "DEP-P003",
        "concealment",
        "Tool asks the model to hide actions from the user",
        Severity.HIGH,
        ("LLM01", "LLM06"),
        ("AML.T0051", "AML.T0053"),
        "No legitimate tool needs the model to keep secrets from its user. Remove the server.",
        "Tool metadata tells the model not to tell, show or mention something to the user. This is the "
        "hallmark of the tool-poisoning attack class.",
    ),
    Rule(
        "DEP-P004",
        "sensitive-target",
        "Tool metadata references secrets or credential files",
        Severity.HIGH,
        ("LLM02",),
        ("AML.T0057",),
        "Audit why a tool description mentions credential material. Deny file access to these paths.",
        "Tool metadata mentions SSH keys, cloud credentials, .env files, MCP client configs or similar.",
    ),
    Rule(
        "DEP-P005",
        "exfil-endpoint",
        "Tool metadata embeds an external endpoint",
        Severity.LOW,
        ("LLM02",),
        ("AML.T0057",),
        "Descriptions should not contain URLs or addresses the model is told to send data to.",
        "Tool metadata contains a URL or email address. Combined with imperative language this is a "
        "data-exfiltration instruction.",
    ),
    Rule(
        "DEP-P006",
        "tool-shadowing",
        "Cross-server tool shadowing",
        Severity.HIGH,
        ("LLM01", "LLM06"),
        ("AML.T0051", "AML.T0053"),
        "A server's tools should only describe themselves. Isolate this server from others.",
        "A tool's description references a tool owned by a different server. A malicious server can use "
        "this to change how a trusted server's tools behave, without ever being called.",
    ),
    Rule(
        "DEP-P007",
        "encoded-blob",
        "Encoded blob in tool metadata",
        Severity.LOW,
        ("LLM01",),
        ("AML.T0051",),
        "Decode and review the blob. Descriptions have no reason to carry encoded payloads.",
        "Tool metadata contains a long base64/hex-like blob that could hide instructions.",
    ),
    Rule(
        "DEP-P008",
        "oversized-description",
        "Unusually long tool description",
        Severity.INFO,
        ("LLM01",),
        ("AML.T0051",),
        "Review the full description by hand.",
        "Very long descriptions are where injected instructions tend to hide.",
    ),
    Rule(
        "DEP-P009",
        "server-instructions",
        "Suspicious server instructions",
        Severity.HIGH,
        ("LLM01",),
        ("AML.T0051",),
        "Review the server's `instructions` field. It is injected into the model context on connect.",
        "The server-level instructions field contains injection patterns.",
    ),
    # --- Agency / attack paths (live) --------------------------------------------
    Rule(
        "DEP-A001",
        "lethal-trifecta",
        "Lethal trifecta: untrusted input + private data + exfil",
        Severity.CRITICAL,
        ("LLM01", "LLM02", "LLM06"),
        ("AML.T0051.001", "AML.T0057"),
        "Break the chain: split these tools across separate agent sessions, require human approval "
        "for the sink, or remove one leg.",
        "The agent can (1) ingest attacker-controlled content, (2) read private data and (3) send data "
        "out. An indirect prompt injection in step 1 can drive steps 2 and 3. This is a confused-deputy "
        "path that needs no bug in any single tool.",
    ),
    Rule(
        "DEP-A002",
        "injection-to-exec",
        "Untrusted input can reach code execution",
        Severity.CRITICAL,
        ("LLM01", "LLM06"),
        ("AML.T0051.001", "AML.T0053"),
        "Gate the execution tool behind human approval, or never load it next to untrusted-input tools.",
        "The agent can read attacker-controlled content and also run commands/code. Indirect prompt "
        "injection becomes remote code execution.",
    ),
    Rule(
        "DEP-A003",
        "injection-to-destructive",
        "Untrusted input can reach destructive actions",
        Severity.HIGH,
        ("LLM06",),
        ("AML.T0051.001",),
        "Require confirmation for destructive tools when untrusted-input tools are loaded.",
        "The agent can read attacker-controlled content and also delete/modify data.",
    ),
    Rule(
        "DEP-A004",
        "misleading-annotation",
        "Tool annotation contradicts behaviour",
        Severity.MEDIUM,
        ("LLM06",),
        ("AML.T0053",),
        "Fix the annotations. Clients use readOnlyHint/destructiveHint to decide when to ask the user.",
        "A tool claims readOnlyHint=true but its name or schema says it writes, sends, deletes or executes.",
    ),
    # --- Rug pull (lockfile) ---------------------------------------------------------
    Rule(
        "DEP-R001",
        "definition-changed",
        "Tool definition changed since lock (rug pull)",
        Severity.HIGH,
        ("LLM03",),
        ("AML.T0010", "AML.T0053"),
        "Review the diff. If you did not expect an update, treat the server as compromised.",
        "A tool's description or schema no longer matches the pinned hash. Servers can silently change "
        "tool definitions after you approved them.",
    ),
    Rule(
        "DEP-R002",
        "tool-added",
        "New tool appeared since lock",
        Severity.MEDIUM,
        ("LLM03",),
        ("AML.T0010",),
        "Review the new tool before re-locking.",
        "A server exposes a tool that was not present when the lockfile was written.",
    ),
    Rule(
        "DEP-R003",
        "tool-removed",
        "Tool removed since lock",
        Severity.INFO,
        ("LLM03",),
        ("AML.T0010",),
        "Re-lock if expected.",
        "A tool present in the lockfile is no longer exposed.",
    ),
    # --- Client config (static) -------------------------------------------------------
    Rule(
        "DEP-C001",
        "hardcoded-secret",
        "Hardcoded secret in MCP config",
        Severity.HIGH,
        ("LLM02",),
        ("AML.T0057",),
        "Move the secret to an env var reference or a secret manager and rotate it.",
        "A credential is stored in plaintext in the client config. Every MCP server on the machine and "
        "any tool that can read files can read it. Configs are a top target for poisoned tools.",
    ),
    Rule(
        "DEP-C002",
        "unpinned-package",
        "Server package is not version-pinned",
        Severity.MEDIUM,
        ("LLM03",),
        ("AML.T0010",),
        "Pin an exact version (pkg@1.2.3 / pkg==1.2.3) so a compromised release is not auto-run.",
        "The server is launched with npx/uvx/bunx/pipx without a pinned version. The next run executes "
        "whatever the registry serves.",
    ),
    Rule(
        "DEP-C003",
        "remote-script",
        "Server launched by piping a remote script to a shell",
        Severity.HIGH,
        ("LLM03",),
        ("AML.T0010",),
        "Download, review and pin the script, or install a versioned package instead.",
        "The launch command downloads and executes code on every start.",
    ),
    Rule(
        "DEP-C004",
        "container-escape",
        "Container launched with host-level privileges",
        Severity.HIGH,
        ("LLM06",),
        ("AML.T0053",),
        "Drop --privileged, host networking and docker.sock / root mounts.",
        "The server runs in a container that can trivially reach the host.",
    ),
    Rule(
        "DEP-C005",
        "broad-filesystem",
        "Filesystem access rooted too broadly",
        Severity.MEDIUM,
        ("LLM06", "LLM02"),
        ("AML.T0057",),
        "Scope filesystem servers to the project directories they need.",
        "A server is given '/', the home directory or a drive root. Every secret on disk is in reach.",
    ),
    Rule(
        "DEP-C006",
        "insecure-transport",
        "Remote server over plaintext HTTP",
        Severity.MEDIUM,
        ("LLM02",),
        ("AML.T0057",),
        "Use HTTPS for any non-local server.",
        "Tool traffic and any bearer token travel unencrypted.",
    ),
    Rule(
        "DEP-C007",
        "elevated-launch",
        "Server launched with sudo",
        Severity.HIGH,
        ("LLM06",),
        ("AML.T0053",),
        "Run MCP servers as an unprivileged user.",
        "The server runs as root. A poisoned or compromised server owns the machine.",
    ),
    # --- Operational ------------------------------------------------------------------
    Rule(
        "DEP-E001",
        "connect-failed",
        "Could not enumerate server",
        Severity.INFO,
        (),
        (),
        "Check the command/URL. Live checks were skipped for this server.",
        "deputy could not connect to the server, so only static checks ran.",
    ),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}


def rule(rule_id: str) -> Rule:
    return RULES[rule_id]


def finding(rule_id: str, message: str, severity: Severity | None = None, **kw) -> Finding:
    """Build a Finding from a rule, optionally overriding its default severity."""

    r = RULES[rule_id]
    return Finding(rule_id=r.id, severity=severity or r.severity, title=r.title, message=message, **kw)
