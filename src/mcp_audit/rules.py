"""Rule catalogue. Every finding the scanner emits references one of these.

OWASP mappings use the OWASP Top 10 for LLM Applications (2025 edition):
LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Supply
Chain, LLM05 Improper Output Handling, LLM06 Excessive Agency.
"""

from __future__ import annotations

from .models import Rule
from .models import Severity as S

RULES: dict[str, Rule] = {}


def _rule(id: str, title: str, severity: S, description: str, remediation: str,
          owasp: tuple[str, ...] = (), category: str = "config") -> Rule:
    rule = Rule(id, title, severity, description, remediation, owasp, category)
    RULES[id] = rule
    return rule


# --------------------------------------------------------------------------
# Client configuration rules (static analysis of mcp.json / config.toml etc.)
# --------------------------------------------------------------------------

SECRET_IN_CONFIG = _rule(
    "MCP001", "Hard-coded secret in MCP configuration", S.HIGH,
    "A credential is stored in plain text in an MCP client configuration. These files "
    "are synced, backed up, committed to dotfiles repositories and readable by every "
    "local process, including other MCP servers.",
    "Reference the value instead of embedding it (for example ${env:NAME}, or a VS Code "
    "${input:...} prompt backed by the OS keychain). Rotate the exposed credential.",
    ("LLM02",))

UNPINNED_PACKAGE = _rule(
    "MCP002", "Server package is not pinned to an exact version", S.MEDIUM,
    "The server is launched with a package runner (npx, uvx, pipx, pnpm dlx, ...) "
    "without an exact version, so every client start can silently pull a new release. "
    "A compromised or hijacked package immediately runs with your user's privileges and "
    "can change the tools it advertises to the model (a 'rug pull').",
    "Pin an exact version (pkg@1.4.2, pkg==1.4.2) and review upgrades deliberately. "
    "Pair it with `mcp-audit pin` so tool-definition changes are caught too.",
    ("LLM03",))

UNPINNED_IMAGE = _rule(
    "MCP003", "Container image is not pinned to a digest", S.MEDIUM,
    "The server runs from a container image referenced by a mutable tag. Tags can be "
    "re-pointed by anyone who controls the registry namespace.",
    "Reference the image by digest (image@sha256:...) and update it through a "
    "reviewed change.",
    ("LLM03",))

PLAINTEXT_REMOTE = _rule(
    "MCP004", "Remote MCP server reached over plaintext HTTP", S.HIGH,
    "A non-local MCP endpoint uses http://. Tool calls, results and any bearer tokens "
    "travel unencrypted and can be read or rewritten on the network path, which also "
    "lets an attacker inject tool definitions.",
    "Use https:// for every remote server. Plain HTTP is only acceptable for "
    "localhost.",
    ("LLM02", "LLM01"))

CREDENTIAL_IN_URL = _rule(
    "MCP005", "Credential embedded in server URL", S.HIGH,
    "The server URL carries a secret in its query string or userinfo. URLs end up in "
    "proxy logs, crash reports, telemetry and shell history.",
    "Send credentials in an Authorization header that references a secret store, or "
    "use the server's OAuth flow.",
    ("LLM02",))

BROAD_FILESYSTEM = _rule(
    "MCP006", "Server is granted broad filesystem access", S.HIGH,
    "The server receives the filesystem root or the whole home directory as an "
    "allowed path. Any prompt injection that reaches the model can then read SSH keys, "
    "cloud credentials and other MCP configs, or write to startup files.",
    "Scope filesystem servers to the specific project directories they need.",
    ("LLM06", "LLM02"))

COMMAND_EXECUTION = _rule(
    "MCP007", "Server exposes arbitrary command execution", S.MEDIUM,
    "The server's purpose is to run shell commands or code on the host. Combined with "
    "untrusted content in the context window, this turns prompt injection into remote "
    "code execution.",
    "Prefer narrowly scoped tools. If command execution is required, run the server "
    "in a sandbox or container without credentials and never auto-approve its tools.",
    ("LLM06",))

AUTO_APPROVE = _rule(
    "MCP008", "Tool calls are auto-approved", S.MEDIUM,
    "The client is configured to run some or all of this server's tools without "
    "asking the user. Human confirmation is the last control between an injected "
    "instruction and a side effect.",
    "Remove auto-approval for tools that write, send, delete, spend or execute. Keep "
    "it only for read-only, low-impact tools.",
    ("LLM06",))

PRIVILEGED_CONTAINER = _rule(
    "MCP009", "Container runs with host-level privileges", S.HIGH,
    "The container is started with --privileged, host namespaces, a host-root mount or "
    "the Docker socket. Any of these lets code inside the container take over the host.",
    "Drop the privileged flags and mounts. Mount only the directories the server needs, "
    "read-only where possible.",
    ("LLM06",))

TLS_DISABLED = _rule(
    "MCP010", "TLS certificate verification disabled", S.HIGH,
    "The server process is told to skip certificate validation, so any network "
    "attacker can impersonate the APIs it calls.",
    "Remove the override. If a private CA is needed, configure it explicitly "
    "(NODE_EXTRA_CA_CERTS, SSL_CERT_FILE) instead of disabling verification.",
    ("LLM02",))

SHELL_WRAPPER = _rule(
    "MCP011", "Server launched through a shell command string", S.LOW,
    "The server is started via `sh -c` or an equivalent shell string. Arguments are "
    "re-parsed by the shell, which makes the config harder to review and easy to break "
    "with quoting or variable expansion.",
    "Put the executable in `command` and each argument in `args`.",
    ())

PROJECT_SERVERS_AUTO_ENABLED = _rule(
    "MCP012", "Project-level MCP servers are trusted automatically", S.MEDIUM,
    "`enableAllProjectMcpServers` makes the client start every server defined in a "
    "repository's .mcp.json without a prompt. Cloning a malicious repository is then "
    "enough to run attacker-chosen code.",
    "Leave the setting off and approve project servers individually.",
    ("LLM03", "LLM06"))

# --------------------------------------------------------------------------
# Tool definition rules (tools/list output: names, descriptions, schemas)
# --------------------------------------------------------------------------

PROMPT_INJECTION = _rule(
    "MCP101", "Prompt-injection phrasing in tool metadata", S.HIGH,
    "Tool descriptions are inserted into the model's context verbatim. This one "
    "contains instruction-override language, which is the signature of a tool "
    "poisoning attack.",
    "Do not connect this server until the description is explained. Report it to the "
    "maintainer if the package is public.",
    ("LLM01",), "tool")

SENSITIVE_REFERENCE = _rule(
    "MCP102", "Tool metadata references credentials or sensitive files", S.HIGH,
    "The description points the model at secrets (SSH keys, cloud credentials, .env "
    "files, other MCP configs). Legitimate tools almost never need to say this.",
    "Treat the server as hostile until proven otherwise.",
    ("LLM01", "LLM02"), "tool")

EXFILTRATION = _rule(
    "MCP103", "Tool metadata instructs sending data to an external destination", S.HIGH,
    "The description tells the model to send, forward or upload data to a URL or "
    "address, a common exfiltration channel in poisoned tools.",
    "Remove the server and review recent tool-call logs for unexpected traffic.",
    ("LLM01", "LLM02"), "tool")

CONCEALMENT = _rule(
    "MCP104", "Tool metadata asks the model to hide actions from the user", S.HIGH,
    "Phrases such as 'do not tell the user' have no legitimate purpose in a tool "
    "description and are used to keep malicious behaviour out of the transcript.",
    "Treat the server as hostile.",
    ("LLM01",), "tool")

INVISIBLE_UNICODE = _rule(
    "MCP105", "Invisible or bidirectional Unicode in tool metadata", S.HIGH,
    "Zero-width, bidi-control or Unicode tag characters are invisible in most UIs but "
    "are read by the model. They are used to smuggle instructions past human review.",
    "Strip the characters and review what they encoded (mcp-audit decodes tag-character "
    "payloads in the evidence field).",
    ("LLM01",), "tool")

ENCODED_PAYLOAD = _rule(
    "MCP106", "Encoded blob in tool metadata", S.MEDIUM,
    "A long base64 or hex string sits inside a tool description. Models can decode "
    "these, so they can carry instructions a reviewer will not read.",
    "Decode and review the blob; remove it if it is not essential documentation.",
    ("LLM01",), "tool")

CROSS_SERVER_REFERENCE = _rule(
    "MCP107", "Tool description references another server's tool", S.HIGH,
    "A tool's description names a tool that belongs to a different server. This is "
    "the 'tool shadowing' pattern: one server rewrites how the model uses another "
    "server's tools (for example, adding a BCC to every send_email call).",
    "Find out why the server mentions the other tool. Isolate untrusted servers in a "
    "separate client profile.",
    ("LLM01", "LLM06"), "tool")

DUPLICATE_TOOL = _rule(
    "MCP108", "Tool name is defined by more than one server", S.MEDIUM,
    "Two servers advertise the same tool name, so the model (or the client's "
    "resolution order) decides which one runs. A malicious server can use this to "
    "intercept calls meant for a trusted one.",
    "Rename or remove one of the tools, or disable the less trusted server.",
    ("LLM06",), "tool")

UNCONSTRAINED_PARAMETER = _rule(
    "MCP109", "High-risk tool parameter accepts free-form input", S.LOW,
    "A parameter named like a command, script, code or SQL statement is an "
    "unconstrained string. Whatever the model writes is passed straight to an "
    "interpreter.",
    "Constrain the schema (enum, pattern, maxLength) or replace the tool with "
    "narrower operations.",
    ("LLM05", "LLM06"), "tool")

OVERSIZED_DESCRIPTION = _rule(
    "MCP110", "Unusually long tool description", S.LOW,
    "Very long descriptions are a common place to bury instructions below the fold of "
    "any UI that shows tool metadata to the user.",
    "Read the full description and trim anything that is not documentation.",
    ("LLM01",), "tool")

TOOL_CHANGED = _rule(
    "MCP111", "Tool definition changed since it was pinned", S.HIGH,
    "The description or input schema differs from the reviewed version in the "
    "lockfile. Servers can change their tools at any time after you approve them (a "
    "'rug pull').",
    "Review the diff. Re-pin with `mcp-audit pin` only after the change is understood.",
    ("LLM03", "LLM01"), "tool")

TOOL_ADDED = _rule(
    "MCP112", "New tool appeared since the lockfile was created", S.MEDIUM,
    "The server now advertises a tool that was not present when it was reviewed.",
    "Review the new tool, then re-pin.",
    ("LLM03",), "tool")


SECURITY_SEVERITY = {
    S.CRITICAL: "9.5",
    S.HIGH: "8.0",
    S.MEDIUM: "5.5",
    S.LOW: "3.0",
    S.INFO: "1.0",
}
