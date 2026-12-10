"""Static checks over MCP client configuration."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from . import rules as R
from .loaders import find_line
from .models import Finding, LoadedConfig, Server
from .secrets import SENSITIVE_NAME, detect, is_reference, redact

NPM_RUNNERS = {"npx", "bunx", "pnpx"}
PY_RUNNERS = {"uvx"}
SHELLS = {"bash", "sh", "zsh", "dash", "fish", "powershell", "pwsh"}
SHELL_STRING_FLAGS = {"-c", "-lc", "-ic", "-command", "-encodedcommand"}
# Hosts where plain HTTP never leaves the machine. Not a bind address.
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}  # noqa: S104

EXEC_PACKAGE = re.compile(
    r"(?i)(?:^|[/@_\-.])(shell|terminal|exec|commands?|cmd|desktop-commander|"
    r"code-runner|run-code|python-repl|repl|bash|powershell)(?:$|[/@_\-.])"
)
NPM_EXACT = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")

DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--name", "--network", "--net", "-p", "--publish",
    "--mount", "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "-l",
    "--label", "--env-file", "--add-host", "--cap-add", "--cap-drop", "--security-opt",
    "--device", "--tmpfs", "-h", "--hostname", "-m", "--memory", "--cpus", "--pid",
    "--ipc", "--restart", "--log-driver", "--dns", "--uts", "--userns", "--cgroupns",
}
TLS_ENV = {
    "NODE_TLS_REJECT_UNAUTHORIZED": "0",
    "PYTHONHTTPSVERIFY": "0",
}
TLS_ARGS = {"--insecure", "--no-verify-ssl", "--no-tls-verify", "--ignore-certificate-errors",
            "--tls-skip-verify", "--skip-tls-verify", "--disable-ssl-verification"}


def _finding(rule, server: Server, message: str, evidence: str | None = None) -> Finding:
    return Finding(rule=rule, message=message, source=server.source, server=server.name,
                   evidence=evidence, line=server.line)


def _base(cmd: str | None) -> str:
    if not cmd:
        return ""
    name = os.path.basename(cmd.replace("\\", "/")).lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def effective_command(server: Server) -> tuple[str, list[str]]:
    """Unwrap `cmd /c npx ...` (the documented Windows pattern) to `npx ...`."""
    cmd, args = _base(server.command), list(server.args)
    if cmd == "cmd" and args and args[0].lower() in ("/c", "/k") and len(args) > 1:
        cmd, args = _base(args[1]), args[2:]
    return cmd, args


# ------------------------------------------------------- package pinning ----

def _first_positional(args: list[str], value_flags: set[str] = frozenset()) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            continue
        if a.startswith("-"):
            i += 2 if (a in value_flags and "=" not in a) else 1
            continue
        return a
    return None


def npm_package(cmd: str, args: list[str]) -> str | None:
    if cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        args = args[1:]
    elif cmd == "npm" and args[:1] and args[0] in ("exec", "x"):
        args = args[1:]
    elif cmd not in NPM_RUNNERS:
        return None
    for i, a in enumerate(args):
        if a in ("-p", "--package") and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--package="):
            return a.split("=", 1)[1]
    return _first_positional(args, {"--node-options", "--registry", "--cache", "--userconfig"})


def npm_pinned(spec: str) -> bool:
    if spec.startswith((".", "/", "~", "file:")):
        return True  # local path: not a registry fetch
    if spec.startswith(("git+", "github:", "git:")) or "://" in spec:
        return bool(re.search(r"#[0-9a-f]{40}$", spec))
    at = spec.rfind("@")
    if at <= 0:
        return False
    return bool(NPM_EXACT.match(spec[at + 1:]))


def python_package(cmd: str, args: list[str]) -> str | None:
    if cmd == "uv" and args[:2] == ["tool", "run"]:
        cmd, args = "uvx", args[2:]
    if cmd == "pipx" and args[:1] == ["run"]:
        args = args[1:]
        for i, a in enumerate(args):
            if a == "--spec" and i + 1 < len(args):
                return args[i + 1]
        return _first_positional(args, {"--python", "--pip-args", "--index-url"})
    if cmd not in PY_RUNNERS:
        return None
    for i, a in enumerate(args):
        if a == "--from" and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--from="):
            return a.split("=", 1)[1]
    return _first_positional(args, {"--with", "--python", "-p", "--index", "--index-url",
                                    "--extra-index-url", "--with-requirements"})


def python_pinned(spec: str) -> bool:
    if spec.startswith((".", "/", "~")):
        return True
    if spec.startswith("git+") or "://" in spec:
        return bool(re.search(r"@[0-9a-f]{40}$", spec))
    return "==" in spec or bool(re.search(r"@\d+(\.\d+)*$", spec))


# --------------------------------------------------------------- checks ----

def check_secrets(server: Server) -> Iterator[Finding]:
    for key, value in server.env.items():
        label = detect(value, key)
        if label:
            yield _finding(R.SECRET_IN_CONFIG, server,
                           f"{label} stored in env var {key}", redact(value))
    for key, value in server.headers.items():
        label = detect(value, key)
        if label:
            yield _finding(R.SECRET_IN_CONFIG, server,
                           f"{label} stored in header {key}", redact(value))
    for i, arg in enumerate(server.args):
        flag, sep, value = arg.partition("=")
        candidate, name = (value, flag) if sep and flag.startswith("-") else (arg, None)
        if name is None and i > 0 and server.args[i - 1].startswith("-"):
            name = server.args[i - 1]
        label = detect(candidate, name)
        if label:
            yield _finding(R.SECRET_IN_CONFIG, server,
                           f"{label} passed as a command-line argument (visible in the process list)",
                           redact(candidate))
            continue
        if "://" in candidate:
            try:
                password = urlsplit(candidate).password
            except ValueError:
                password = None
            if password and not is_reference(password):
                yield _finding(R.SECRET_IN_CONFIG, server,
                               "password embedded in a connection string argument", redact(password))


def check_supply_chain(server: Server) -> Iterator[Finding]:
    cmd, args = effective_command(server)
    spec = npm_package(cmd, args)
    if spec and not npm_pinned(spec):
        yield _finding(R.UNPINNED_PACKAGE, server,
                       f"`{cmd}` fetches `{spec}` without an exact version", spec)
        return
    spec = python_package(cmd, args)
    if spec and not python_pinned(spec):
        yield _finding(R.UNPINNED_PACKAGE, server,
                       f"`{cmd}` fetches `{spec}` without an exact version", spec)


def docker_run(cmd: str, args: list[str]) -> tuple[str | None, list[str]]:
    """Return (image, flags) for `docker run` / `podman run` invocations."""
    if cmd not in ("docker", "podman", "nerdctl"):
        return None, []
    try:
        start = args.index("run") + 1
    except ValueError:
        return None, []
    i = start
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            i += 2 if (a in DOCKER_VALUE_FLAGS and "=" not in a) else 1
            continue
        return a, args[start:i]
    return None, args[start:]


def _flag_values(flags: list[str], names: tuple[str, ...]) -> list[str]:
    values = []
    for i, a in enumerate(flags):
        for name in names:
            if a == name and i + 1 < len(flags):
                values.append(flags[i + 1])
            elif a.startswith(name + "="):
                values.append(a.split("=", 1)[1])
    return values


def check_container(server: Server) -> Iterator[Finding]:
    cmd, args = effective_command(server)
    image, flags = docker_run(cmd, args)
    if image is None:
        return
    if "@sha256:" not in image:
        tag = image.rsplit(":", 1)[1] if ":" in image.split("/")[-1] else "latest"
        yield _finding(R.UNPINNED_IMAGE, server,
                       f"image `{image}` uses mutable tag `{tag}`", image)

    reasons = []
    if "--privileged" in flags:
        reasons.append("--privileged")
    for ns in ("--pid", "--network", "--net", "--ipc", "--uts", "--userns"):
        if "host" in _flag_values(flags, (ns,)):
            reasons.append(f"{ns}=host")
    for cap in _flag_values(flags, ("--cap-add",)):
        if cap.upper() in ("ALL", "SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN"):
            reasons.append(f"--cap-add={cap}")
    for vol in _flag_values(flags, ("-v", "--volume", "--mount")):
        src = vol.split(",")[0].split("=", 1)[-1] if vol.startswith(("type=", "source=", "src=")) else vol.split(":")[0]
        if "docker.sock" in vol:
            reasons.append(f"Docker socket mounted ({vol})")
        elif src in ("/", "~", "$HOME", "${HOME}") or src == os.path.expanduser("~"):
            reasons.append(f"host path `{src}` mounted ({vol})")
    if reasons:
        yield _finding(R.PRIVILEGED_CONTAINER, server,
                       "container gets host-level access: " + ", ".join(reasons))


def _path_scope(arg: str) -> str | None:
    home = os.path.expanduser("~")
    a = arg.strip().rstrip("/\\") or arg.strip()
    if a in ("/", "\\") or re.fullmatch(r"[A-Za-z]:[\\/]?", a):
        return "the filesystem root"
    if a in ("~", "$HOME", "${HOME}", "%USERPROFILE%", "%HOMEPATH%"):
        return "the entire home directory"
    expanded = os.path.normpath(os.path.expanduser(os.path.expandvars(a)))
    if expanded == os.path.normpath(home) or re.fullmatch(r"/(Users|home)/[^/]+", a):
        return "the entire home directory"
    return None


def check_filesystem_scope(server: Server) -> Iterator[Finding]:
    _, args = effective_command(server)
    for arg in args:
        if arg.startswith("-") and "=" not in arg:
            continue
        value = arg.split("=", 1)[1] if arg.startswith("-") else arg
        scope = _path_scope(value)
        if scope:
            yield _finding(R.BROAD_FILESYSTEM, server, f"server is given {scope} (`{value}`)", value)


def check_execution(server: Server) -> Iterator[Finding]:
    cmd, args = effective_command(server)
    lowered = [a.lower() for a in args]
    if cmd in SHELLS and any(a in SHELL_STRING_FLAGS for a in lowered):
        yield _finding(R.SHELL_WRAPPER, server, f"launched via `{cmd} {args[0]} ...`")

    package = npm_package(cmd, args) or python_package(cmd, args)
    interpreters = SHELLS | {"node", "python", "python3", "docker", "podman", "uv"}
    if package:
        candidates = [package]
    elif cmd not in interpreters:
        candidates = [cmd]
    else:
        candidates = []
    image, _ = docker_run(cmd, args)
    if image:
        candidates.append(image)
    candidates.append(server.name)
    for value in candidates:
        if value and EXEC_PACKAGE.search(value):
            yield _finding(R.COMMAND_EXECUTION, server,
                           f"`{value}` appears to provide shell or code execution", value)
            return


def check_transport(server: Server) -> Iterator[Finding]:
    if not server.url:
        return
    try:
        parts = urlsplit(server.url)
    except ValueError:
        return
    host = (parts.hostname or "").lower()
    if parts.scheme == "http" and host not in LOCAL_HOSTS and not host.endswith(".localhost"):
        yield _finding(R.PLAINTEXT_REMOTE, server, f"remote endpoint `{host}` uses http://",
                       f"{parts.scheme}://{parts.netloc}{parts.path}")
    if parts.password or (parts.username and detect(parts.username, "token")):
        yield _finding(R.CREDENTIAL_IN_URL, server, "credentials in URL userinfo",
                       redact(parts.password or parts.username or ""))
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if value and SENSITIVE_NAME.search(key) and not value.startswith("$"):
            yield _finding(R.CREDENTIAL_IN_URL, server, f"query parameter `{key}` carries a secret",
                           redact(value))


def check_tls(server: Server) -> Iterator[Finding]:
    for key, bad in TLS_ENV.items():
        if server.env.get(key, "").strip() == bad:
            yield _finding(R.TLS_DISABLED, server, f"{key}={bad} in server environment")
    tokens = [tok for arg in server.args for tok in arg.split()]  # also inside `sh -c "..."`
    for tok in tokens:
        if tok.split("=", 1)[0].lower() in TLS_ARGS:
            yield _finding(R.TLS_DISABLED, server, f"`{tok}` passed to server")
            return


def check_auto_approve(server: Server) -> Iterator[Finding]:
    raw = server.raw
    for key in ("autoApprove", "alwaysAllow", "auto_approve", "autoApproveTools"):
        value = raw.get(key)
        if value:
            tools = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
            yield _finding(R.AUTO_APPROVE, server, f"`{key}` set: {tools}")
    if raw.get("trust") is True:
        yield _finding(R.AUTO_APPROVE, server, "`trust: true` skips every tool confirmation for this server")


SERVER_CHECKS = (
    check_secrets, check_supply_chain, check_container, check_filesystem_scope,
    check_execution, check_transport, check_tls, check_auto_approve,
)


def check_server(server: Server) -> list[Finding]:
    findings: list[Finding] = []
    for check in SERVER_CHECKS:
        findings.extend(check(server))
    return findings


def check_client_settings(config: LoadedConfig) -> list[Finding]:
    """Client-level settings that change how servers are trusted."""
    data: dict[str, Any] = config.data
    findings: list[Finding] = []
    if data.get("enableAllProjectMcpServers") is True:
        findings.append(Finding(R.PROJECT_SERVERS_AUTO_ENABLED,
                                "enableAllProjectMcpServers is true", config.path,
                                line=find_line(config.text, "enableAllProjectMcpServers")))
    permissions = data.get("permissions")
    if isinstance(permissions, dict):
        for entry in permissions.get("allow") or []:
            entry = str(entry)
            if not entry.startswith("mcp__"):
                continue
            parts = entry.split("__")
            if len(parts) == 2 or parts[-1] in ("*", ""):
                findings.append(Finding(R.AUTO_APPROVE,
                                        f"permission rule `{entry}` auto-approves every tool on server `{parts[1]}`",
                                        config.path, server=parts[1],
                                        line=find_line(config.text, entry)))
    return findings


def check_config(config: LoadedConfig) -> list[Finding]:
    findings = check_client_settings(config)
    for server in config.servers:
        findings.extend(check_server(server))
    return findings
