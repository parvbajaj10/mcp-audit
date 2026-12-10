# Changelog

## 0.1.0

First release.

- Config loaders for Claude Desktop, Claude Code (`.mcp.json`, `~/.claude.json`, settings),
  Cursor, VS Code (JSONC), Windsurf, Cline, Gemini CLI and Codex (`config.toml`).
- 12 configuration rules (MCP001 to MCP012) and 12 tool-definition rules (MCP101 to MCP112).
- Lockfile pinning of tool definitions for rug-pull detection.
- Text, JSON and SARIF 2.1.0 output with OWASP LLM Top 10 tags.
- Composite GitHub Action (`uses: parvbajaj10/mcp-audit@v0.1.0`).
