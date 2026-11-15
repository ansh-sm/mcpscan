# MCP-SCAN Technical Audit

Audit date: 2026-11-16

## Project summary

`mcpscan` is a Python 3.11+ CLI and GitHub Action that launches a trusted MCP
server over stdio or connects to an HTTP/SSE MCP endpoint, enumerates the
metadata it advertises, applies eight heuristic security rules, and emits
terminal, SARIF, JSON, Markdown, and self-contained HTML reports. It is a
metadata scanner, not a runtime security sandbox or a proof of server safety.

## Confirmed findings

| Severity | Finding | Evidence and impact | Status |
| --- | --- | --- | --- |
| P1 | Stored XSS in HTML reports | Before this audit, target-controlled finding evidence and names were interpolated into inline event-handler JavaScript and raw JSON inside a `<script>` element. A malicious MCP server could cause code execution when a reviewer opened a generated report. | Fixed |
| P2 | Auto-discovered configuration was ignored | `scan` used its hard-coded option defaults whenever `--config` was absent, so `.mcpscan.yml` settings such as `timeout` and `fail_under` were silently ineffective. CI gates could therefore apply a weaker threshold than configured. | Fixed |
| P2 | Config mistakes were silently accepted | Pydantic's default extra-field behavior ignored unknown YAML keys, allowing a typo such as `fail_uder` to fall back to defaults. | Fixed |
| P2 | Documented nested report paths failed | The README documents output paths such as `reports/security-posture.sarif`, but reporter save methods did not create parent directories. | Fixed |

### Resolution evidence

- `src/mcpscan/reporters/html_reporter.py:39` JSON-encodes values passed into
  event handlers and protects JSON script payloads by escaping `<`, `>`, and
  `&`. The regression at `tests/test_filtering_and_html.py:60` covers a
  `</script>` and quote-breaking payload.
- `src/mcpscan/cli.py:39` distinguishes omitted options (`None`) from explicit
  values, including explicit legacy defaults; `tests/test_config.py:158`
  verifies both precedence cases.
- `src/mcpscan/config.py:77` and `:99` reject unknown configuration fields.
- `src/mcpscan/reporters/file_utils.py:6` centralizes UTF-8 writes and creates
  only the parent directories explicitly implied by an output path.

## Risks assessed but not treated as defects

- stdio scanning intentionally executes the supplied command. This is a trust
  boundary, not a sandbox; `SECURITY.md` already requires authorization and
  isolation for untrusted targets. Do not scan untrusted local packages on a
  developer workstation.
- The scanner reports heuristic metadata indicators. It cannot establish that
  tool implementations enforce the schemas they advertise, nor can it prove a
  server is free of runtime vulnerabilities.
- Remote SSE targets are external services. The current product permits both
  HTTP and HTTPS for local development compatibility; production CI should use
  HTTPS and network egress controls.

## Verification performed

- Passed: `python -m pytest tests/test_config.py tests/test_filtering_and_html.py -k "not html_dashboard_generation and not rule_filtering_select_and_ignore" -q` — 11 passed, 2 deselected.
- Passed: `python -m ruff check src tests`.
- Passed: `python -m compileall -q src`.
- Passed: `mcpscan --help` and `mcpscan list-rules` (8 rules listed).
- Passed: `git diff --check`.
- Not completed: wheel build. The virtual environment lacks `pip` and
  `hatchling`; isolated build dependency installation failed because DNS/network
  access to PyPI is unavailable in this environment.
- Not completed: the full suite did not finish within the available 30-second
  command window; it stalled at the first async test in
  `tests/test_scan_integrity.py`. This was observed before code changes and
  should be reproduced in CI or a non-sandboxed Windows environment.

## Production readiness

The scanner is materially safer for its intended metadata-analysis use after
these fixes, and focused tests plus linting pass. It should not be labeled fully
production-ready until the complete cross-platform test suite and package build
are green in CI, dependencies are audited in a networked build environment,
and deployment policies document the execution trust boundary for stdio targets.
