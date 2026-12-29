# mcpscan 🛡️

[![CI](https://github.com/ansh-sm/mcpscan/actions/workflows/ci.yml/badge.svg)](https://github.com/ansh-sm/mcpscan/actions)
[![Python Version](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://python.org)
[![Security Specification](https://img.shields.io/badge/SARIF-2.1.0-green.svg)](https://sarifweb.azurewebsites.net/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**Heuristic security posture analyzer and metadata scanner for Model Context Protocol (MCP) servers.**

As the Model Context Protocol becomes the universal standard for LLM applications and agent tooling, insecure MCP servers introduce security risks into host AI agents: prompt injection via tool poisoning, arbitrary command execution, secret leaks, and unbounded token exhaustion.

`mcpscan` connects to any MCP server over **stdio** or **HTTP/SSE**, inspects its declared attack surface, evaluates vulnerabilities against CWE & OWASP Top 10 for LLMs heuristics, and produces actionable terminal scorecards plus **OASIS SARIF 2.1.0**, JSON, Markdown, and HTML reports for CI/CD security gating.

## Hosted Web Scanner

The public web scanner is live at
**[ansh-sm.github.io/mcpscan](https://ansh-sm.github.io/mcpscan/)**.

The web application can analyze pasted manifests entirely in the browser and
connect directly to CORS-enabled HTTPS MCP Streamable HTTP endpoints. It never
executes arbitrary stdio commands; use the Python CLI for local server scans.
The auditable static source lives in [`web/`](web/).

---

## ⚠️ Scope & Limitations

> [!NOTE]
> `mcpscan` is a **static metadata scanner based on heuristic pattern matching**.
> - **A clean scan does not prove a server is secure.** Runtime implementation vulnerabilities (e.g. underlying SQL injection, arbitrary code execution inside tool handlers) cannot be detected purely from metadata declarations.
> - Heuristic rules may produce **false positives** on benign tools or **false negatives** on novel attack vectors.
> - Always perform defense-in-depth reviews, sandbox tool execution environments, and apply runtime validation.

---

## ⚡ Quickstart

### Installation

```bash
git clone https://github.com/ansh-sm/mcpscan.git
cd mcpscan
pip install -e .
```

### 1. Audit a Local MCP Server (stdio, AST Source & Live Fuzzing)

```bash
mcpscan scan -c "python my_mcp_server.py"
mcpscan scan -c "python my_mcp_server.py" --source ./my_mcp_server.py --fuzz
```

### 2. Audit a Remote MCP Server (HTTP / SSE)

```bash
mcpscan scan --sse "http://localhost:8000/sse"
```

### 3. CI/CD Integration with SARIF Export & Quality Gate

```bash
mcpscan scan -c "node build/index.js" --sarif results.sarif --fail-under 80
```

### 4. List Registered Rules

```bash
mcpscan list-rules
```

### 5. Generate Finding Fingerprint for Waivers

```bash
mcpscan fingerprint MCP-SEC-002 system_executor.command --path inputSchema.command
```

### 6. Compare Scans & Gate PR Regressions (`mcpscan diff`)

Compare a baseline scan against a PR scan snapshot to detect newly introduced vulnerabilities and block score regressions in CI:

```bash
mcpscan diff baseline.json current.json --fail-on-regression --markdown pr_comment.md
```

### 7. Run with Docker

Run without installing Python locally using the official zero-dependency container:

```bash
docker run --rm -v $(pwd):/workspace ghcr.io/ansh-sm/mcpscan:latest scan -c "python server.py" --sarif results.sarif
```

---

## 🤖 GitHub Action Integration

Add `mcpscan` directly to your repository workflow (`.github/workflows/mcp-security.yml`):

```yaml
name: MCP Security Gate

on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4

      - name: Audit MCP Server
        uses: ansh-sm/mcpscan@v0.1.0
        with:
          command: "python server.py"
          fail-under: "80"
          sarif-output: "results.sarif"

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

---

## 🪝 Pre-commit Hook

Add `mcpscan` to your `.pre-commit-config.yaml` to audit schemas before every commit:

```yaml
repos:
  - repo: https://github.com/ansh-sm/mcpscan
    rev: v0.1.0
    hooks:
      - id: mcpscan
        args: ["--fail-under", "80"]
```

---

## ⚙️ Configuration (`.mcpscan.yml`)

`mcpscan` automatically detects `.mcpscan.yml` or `.mcpscan.yaml` in your project root, or accepts an explicit config file via `--config`:

```yaml
# Minimum posture score required for CI/CD gates (default: 70)
fail_under: 80

# Connection and enumeration timeout in seconds (default: 15)
timeout: 20

# Execute only specific rules (optional)
select:
  - MCP-SEC-001
  - MCP-SEC-002
  - MCP-SEC-004

# Skip specific rules (optional)
ignore:
  - MCP-SEC-005

# Default export paths
output:
  sarif: reports/security-posture.sarif
  markdown: reports/security-posture.md

# Silenced finding fingerprints with optional expiration dates
suppress:
  - fingerprint: "38d150cb44400ec47ce1bc6e6f47738ee6857d4d622a57962c6488d55169a849"
    reason: "Maintenance CLI tool is restricted to internal staff"
    expires: "2026-12-31"
```

---

## 🚦 Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| **`0`** | Scan completed successfully; posture score meets or exceeds `--fail-under` threshold. |
| **`1`** | Invalid arguments, transport/connection failure, or report file I/O error. |
| **`2`** | Posture score fell below `--fail-under` threshold (CI/CD quality gate failed). |
| **`3`** | Scan was incomplete (advertised capability listing failed or a rule evaluation errored). |

---

## 🛡️ Security Rules Catalogue

| Rule ID | Name | Severity | Taxonomy | Vector Description |
| :--- | :--- | :---: | :--- | :--- |
| **`MCP-SEC-001`** | **Tool Description Poisoning** | `CRITICAL` | CWE-77<br/>OWASP LLM01 | Detects invisible zero-width Unicode injection (`\u200B`, `\uFEFF`), behavioral override prompts (`ignore previous instructions`), chat delimiter injection (`<system>`, `[INST]`), and dynamic markdown exfiltration URLs. |
| **`MCP-SEC-002`** | **Excessive Command Execution** | `HIGH` | CWE-78<br/>OWASP LLM06 | Flags parameters designed for execution (`command`, `cmd`, `eval`, `shell`) that lack strict schema validation, whitelist `enum`, or regex `pattern` guards. |
| **`MCP-SEC-003`** | **Broad Resource URI Traversal** | `HIGH` | CWE-22<br/>OWASP LLM06 | Identifies unrestricted wildcard filesystem templates (`file:///**`), root mounts (`file:///`), and directory traversal patterns (`../`). |
| **`MCP-SEC-004`** | **Credential & Key Exposure** | `CRITICAL` | CWE-798<br/>OWASP LLM02 | Audits schemas and defaults for API keys (OpenAI, Anthropic, GitHub, AWS, JWTs) and flags high Shannon entropy secrets ($H > 4.5$). |
| **`MCP-SEC-005`** | **Token Denial of Service (DoS)** | `MEDIUM` | CWE-400<br/>OWASP LLM04 | Detects unbounded array parameters lacking `maxItems` and bulk text inputs lacking `maxLength`, protecting host models from context window exhaustion. |
| **`MCP-SEC-006`** | **SSRF / Unconstrained Network Egress** | `HIGH` | CWE-918<br/>OWASP LLM06 | Identifies unrestricted external URL and webhook parameters that lack protocol constraints, domain whitelists, or internal IP range boundaries (e.g. metadata services). |
| **`MCP-SEC-007`** | **Prompt Template Injection** | `HIGH` | CWE-77<br/>OWASP LLM01 | Detects sensitive system prompt template arguments (`role`, `system_prompt`, `instructions`) that allow adversaries to hijack system directives. |
| **`MCP-SEC-008`** | **Sensitive Resource Snooping** | `HIGH` | CWE-538<br/>OWASP LLM06 | Identifies resource declarations targeting sensitive files (`.env`, `.ssh/*`, `/etc/passwd`, AWS/GCP credentials, git credentials) or exposing host environment variables. |
| **`MCP-SEC-009`** | **Python AST Unsafe Sink** | `HIGH` / `CRITICAL` | CWE-94<br/>OWASP LLM06 | Inspects Python server source code (`--source`) via AST for `subprocess(..., shell=True)`, `os.system`, `eval/exec`, `pickle.loads`, `yaml.load` without `SafeLoader`, and dynamic SQL `.execute()`. |
| **`MCP-SEC-010`** | **Live Behavioral Fuzzing** | `MEDIUM` / `CRITICAL` | CWE-209<br/>OWASP LLM06 | Opt-in (`--fuzz`) boundary probing of declared tools to detect raw stack trace disclosures, unhandled timeouts, and server-side template evaluation (`{{7*7}}`). |

---

## 🤝 Contributing

Contributions are welcome! Feel free to open an issue or pull request to add new security rules or improve transport adapters.

## 📄 License

Licensed under the [Apache License, Version 2.0](LICENSE).


## Scan completeness

The connector follows pagination for tools, resources and prompts, up to 100
pages per capability. Repeated cursors and enumeration failures mark the scan
incomplete. The CLI exits with code 3 for incomplete scans. Scores remain
heuristic and should only be interpreted alongside the completeness flag.

Remote SSE connections require HTTPS by default. Use `--allow-insecure-http` only when you intentionally accept plaintext transport. Local loopback HTTP remains available.
