"""Discover and parse MCP client configs, and run static checks on them.

Static checks never start a server. They only read the config file.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

from .models import Finding, ServerSpec
from .rules import finding

# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


def _candidates() -> list[tuple[str, Path]]:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    xdg = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
    cwd = Path.cwd()
    return [
        ("claude-desktop", xdg / "Claude" / "claude_desktop_config.json"),
        ("claude-desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
        ("claude-desktop", appdata / "Claude" / "claude_desktop_config.json"),
        ("claude-code", home / ".claude.json"),
        ("claude-code", cwd / ".mcp.json"),
        ("cursor", home / ".cursor" / "mcp.json"),
        ("cursor", cwd / ".cursor" / "mcp.json"),
        ("vscode", cwd / ".vscode" / "mcp.json"),
        ("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ("gemini-cli", home / ".gemini" / "settings.json"),
        ("gemini-cli", cwd / ".gemini" / "settings.json"),
    ]


def discover_configs() -> list[tuple[str, Path]]:
    """Return (client, path) for every known MCP client config that exists on this machine."""
    seen: set[Path] = set()
    found = []
    for client, path in _candidates():
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        found.append((client, path))
    return found


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _spec_from_entry(name: str, entry: dict, source: str, client: str | None) -> ServerSpec | None:
    if not isinstance(entry, dict):
        return None
    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")
    if url:
        return ServerSpec(
            name=name,
            transport="http",
            url=str(url),
            headers={str(k): str(v) for k, v in (entry.get("headers") or {}).items()},
            env={str(k): str(v) for k, v in (entry.get("env") or {}).items()},
            source=source,
            client=client,
        )
    if entry.get("command"):
        return ServerSpec(
            name=name,
            transport="stdio",
            command=str(entry["command"]),
            args=[str(a) for a in entry.get("args") or []],
            env={str(k): str(v) for k, v in (entry.get("env") or {}).items()},
            source=source,
            client=client,
        )
    return None


def parse_config(path: Path, client: str | None = None) -> list[ServerSpec]:
    """Parse any of the common MCP config shapes into ServerSpecs."""
    data = json.loads(path.read_text(encoding="utf-8"))
    source = str(path)
    blocks: list[tuple[str, dict]] = []

    if isinstance(data.get("mcpServers"), dict):
        blocks.append(("", data["mcpServers"]))
    if isinstance(data.get("servers"), dict):  # VS Code
        blocks.append(("", data["servers"]))
    if isinstance(data.get("mcp"), dict) and isinstance(data["mcp"].get("servers"), dict):
        blocks.append(("", data["mcp"]["servers"]))
    # Claude Code keeps per-project servers under projects.<path>.mcpServers
    for proj_path, proj in (data.get("projects") or {}).items():
        if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict) and proj["mcpServers"]:
            blocks.append((f"{Path(proj_path).name}:", proj["mcpServers"]))

    specs = []
    for prefix, servers in blocks:
        for name, entry in servers.items():
            spec = _spec_from_entry(f"{prefix}{name}", entry, source, client)
            if spec:
                specs.append(spec)
    return specs


# ---------------------------------------------------------------------------
# Static checks
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("Stripe key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Bearer token", re.compile(r"^Bearer\s+[A-Za-z0-9._\-]{20,}$")),
    ("Connection string with password", re.compile(r"\b[a-z+]+://[^:/\s]+:[^@/\s]{3,}@")),
]
SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PAT|CREDENTIAL|AUTH)", re.IGNORECASE)
ENV_REF = re.compile(
    r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{(env|input):[^}]+\}$|^<.*>$|^(your|xxx|changeme|example)", re.IGNORECASE
)

RUNNERS = {"npx", "bunx", "uvx", "pnpx", "pipx", "dlx"}
PACKAGE_FLAGS = {"--from", "-p", "--package", "--spec"}
RUNNER_FLAGS_WITH_VALUE = {"--python", "--with", "--registry", "--index", "--index-url"}


def redact(value: str) -> str:
    value = value.strip()
    prefix = "Bearer " if value.startswith("Bearer ") else ""
    value = value.removeprefix(prefix)
    if len(value) <= 8:
        return prefix + "****"
    return f"{prefix}{value[:4]}…{value[-2:]} ({len(value)} chars)"


def _classify_secret(value: str) -> str | None:
    for label, rx in SECRET_PATTERNS:
        if rx.search(value):
            return label
    return None


def _check_secrets(spec: ServerSpec) -> list[Finding]:
    out = []
    kv = [("env", k, v) for k, v in spec.env.items()] + [("header", k, v) for k, v in spec.headers.items()]
    for kind, key, value in kv:
        if not value or ENV_REF.match(value.strip()):
            continue
        label = _classify_secret(value)
        if (
            label is None
            and SECRET_NAME.search(key)
            and len(value) >= 12
            and " " not in value.removeprefix("Bearer ").strip()
        ):
            label = "Credential-like value"
        if label:
            out.append(
                finding(
                    "DEP-C001",
                    f"{label} stored in plaintext {kind} '{key}' of server '{spec.name}'.",
                    server=spec.name,
                    source=spec.source,
                    evidence=f"{key}={redact(value)}",
                )
            )
    for i, arg in enumerate(spec.args):
        label = _classify_secret(arg)
        if label:
            out.append(
                finding(
                    "DEP-C001",
                    f"{label} passed as command-line argument #{i} of server '{spec.name}' "
                    "(also visible to every local user via the process list).",
                    server=spec.name,
                    source=spec.source,
                    evidence=redact(arg),
                )
            )
    if spec.url:
        label = _classify_secret(spec.url)
        q = urlparse(spec.url).query
        if label or re.search(r"(api[_-]?key|token|secret)=", q, re.IGNORECASE):
            out.append(
                finding(
                    "DEP-C001",
                    f"Credential embedded in the URL of server '{spec.name}'.",
                    server=spec.name,
                    source=spec.source,
                    evidence=redact(spec.url),
                )
            )
    return out


def _pkg_is_pinned(runner: str, pkg: str) -> bool:
    if runner in {"uvx", "pipx"}:
        return bool(re.search(r"(==|@)\d", pkg)) or pkg.startswith(("git+", "/", "./", "file:"))
    if pkg.startswith(("/", "./", "../", "file:", "git+", "http")):
        return True
    body = pkg.removeprefix("@")
    if "@" not in body:
        return False
    version = body.rsplit("@", 1)[1]
    return bool(re.match(r"^v?\d+\.\d+\.\d+", version))


def _check_launch(spec: ServerSpec) -> list[Finding]:
    if spec.transport != "stdio" or not spec.command:
        return []
    out = []
    cmd = Path(spec.command).name.lower()
    argv = [cmd, *spec.args]
    joined = " ".join(argv)

    if cmd == "sudo" or "sudo " in joined:
        out.append(
            finding(
                "DEP-C007",
                f"Server '{spec.name}' is started via sudo.",
                server=spec.name,
                source=spec.source,
                evidence=joined[:200],
            )
        )

    # Package runners: first positional arg is the package.
    runner_idx = next((i for i, a in enumerate(argv) if Path(a).name.lower() in RUNNERS), None)
    if runner_idx is not None:
        runner = Path(argv[runner_idx]).name.lower()
        rest = argv[runner_idx + 1 :]
        if runner == "pipx" and rest[:1] == ["run"]:
            rest = rest[1:]
        pkg = None
        it = iter(rest)
        for a in it:
            if a in PACKAGE_FLAGS:  # `uvx --from pkg cmd`, `npx -p pkg cmd`
                pkg = next(it, None)
                break
            if a in RUNNER_FLAGS_WITH_VALUE:
                next(it, None)
                continue
            if a.startswith("-"):
                continue
            pkg = a
            break
        if pkg and not _pkg_is_pinned(runner, pkg):
            out.append(
                finding(
                    "DEP-C002",
                    f"Server '{spec.name}' runs '{pkg}' via {runner} without a pinned version.",
                    server=spec.name,
                    source=spec.source,
                    evidence=joined[:200],
                )
            )

    shell = cmd in {"sh", "bash", "zsh", "dash", "pwsh", "powershell", "cmd"} or re.search(
        r"\|\s*(ba|z|da)?sh\b", joined
    )
    if shell:
        if re.search(r"\b(curl|wget|iwr|invoke-webrequest|irm)\b", joined, re.IGNORECASE):
            out.append(
                finding(
                    "DEP-C003",
                    f"Server '{spec.name}' fetches and executes a remote script.",
                    server=spec.name,
                    source=spec.source,
                    evidence=joined[:200],
                )
            )

    if cmd in {"docker", "podman", "nerdctl"}:
        reasons = []
        if "--privileged" in spec.args:
            reasons.append("--privileged")
        if (
            any(a in ("--network=host", "--net=host") for a in spec.args)
            or _flag_value(spec.args, ("--network", "--net")) == "host"
        ):
            reasons.append("host networking")
        if _flag_value(spec.args, ("--pid",)) == "host" or "--pid=host" in spec.args:
            reasons.append("host PID namespace")
        for v in _flag_values(spec.args, ("-v", "--volume", "--mount")):
            src = v.split(":", 1)[0].replace("source=", "").split(",")[0]
            if "docker.sock" in v:
                reasons.append(f"docker socket mount ({v})")
            elif src in ("/", "/etc", "/root", "~", "$HOME", "${HOME}") or src == str(Path.home()):
                reasons.append(f"host mount {src}")
        if "--cap-add=ALL" in spec.args or _flag_value(spec.args, ("--cap-add",)) in ("ALL", "SYS_ADMIN"):
            reasons.append("dangerous capabilities")
        if reasons:
            out.append(
                finding(
                    "DEP-C004",
                    f"Container for '{spec.name}' runs with: {', '.join(reasons)}.",
                    server=spec.name,
                    source=spec.source,
                    evidence=joined[:200],
                )
            )

    if "filesystem" in joined or "fs-server" in joined or "file-server" in joined:
        home = str(Path.home())
        for a in spec.args:
            if a in ("/", "~", "~/", "$HOME", "${HOME}", home, home + "/", "C:\\", "C:/", "/home", "/Users"):
                out.append(
                    finding(
                        "DEP-C005",
                        f"Filesystem server '{spec.name}' is rooted at '{a}'.",
                        server=spec.name,
                        source=spec.source,
                        evidence=joined[:200],
                    )
                )
                break
    return out


def _flag_value(args: list[str], names: tuple[str, ...]) -> str | None:
    vals = _flag_values(args, names)
    return vals[0] if vals else None


def _flag_values(args: list[str], names: tuple[str, ...]) -> list[str]:
    out = []
    for i, a in enumerate(args):
        for n in names:
            if a == n and i + 1 < len(args):
                out.append(args[i + 1])
            elif a.startswith(n + "="):
                out.append(a.split("=", 1)[1])
    return out


def _check_transport(spec: ServerSpec) -> list[Finding]:
    if spec.transport != "http" or not spec.url:
        return []
    u = urlparse(spec.url)
    local = (u.hostname or "") in ("localhost", "127.0.0.1", "::1") or (u.hostname or "").endswith(".localhost")
    if u.scheme == "http" and not local:
        return [
            finding(
                "DEP-C006",
                f"Server '{spec.name}' is reached over plaintext HTTP at {u.hostname}.",
                server=spec.name,
                source=spec.source,
                evidence=spec.url,
            )
        ]
    return []


def static_checks(spec: ServerSpec) -> list[Finding]:
    return [*_check_secrets(spec), *_check_launch(spec), *_check_transport(spec)]


def spec_from_cli(command: str | None = None, url: str | None = None, name: str | None = None) -> ServerSpec:
    import shlex

    if url:
        return ServerSpec(name=name or (urlparse(url).netloc or "remote"), transport="http", url=url, source="cli")
    assert command
    argv = shlex.split(command, posix=sys.platform != "win32")
    return ServerSpec(name=name or Path(argv[0]).name, transport="stdio", command=argv[0], args=argv[1:], source="cli")
