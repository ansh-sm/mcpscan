# MCP-SCAN Web

The hosted, local-first interface for MCP-SCAN.

## Capabilities

- Connect directly to CORS-enabled HTTPS MCP Streamable HTTP endpoints.
- Analyze pasted MCP metadata manifests entirely in the browser.
- Run eight heuristic checks for prompt poisoning, command execution,
  resource traversal, secret exposure, token exhaustion, SSRF, prompt
  injection, and sensitive resource snooping.
- Produce a posture score, grade, remediation guidance, and downloadable JSON.

The hosted application never runs arbitrary stdio commands. Local MCP servers
should be scanned with the Python CLI in the repository root.

## Development

No build step or JavaScript dependencies are required. Serve `dist/` with any
static HTTP server:

```powershell
python -m http.server 4173 --directory dist
```

The Sites deployment configuration is stored in `.openai/hosting.json`.

## Production

Private deployment: <https://mcpscan-security.zestykey1.chatgpt.site>
