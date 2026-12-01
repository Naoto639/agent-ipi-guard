# `npx agent-ipi-guard`

Zero-dependency Node.js launcher for **Agent-IPI Guard v5.0** designed for JavaScript/TypeScript MCP setups (Claude Desktop, Cursor, VS Code, Claude Code).

## Usage

```bash
# Scan local MCP configs for Tool Poisoning, Shadowing, unpinned npx packages & hardcoded secrets
npx agent-ipi-guard scan

# Wrap any mcp.json behind Agent-IPI Guard runtime proxy
npx agent-ipi-guard wrap --config .mcp.json --out .mcp.guarded.json

# Print ready-to-paste Claude Code PreToolUse / PostToolUse Hooks config
npx agent-ipi-guard hook print-config
```
