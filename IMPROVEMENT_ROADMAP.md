# MCP-SCAN Improvement Roadmap

## P1 — required before a production release

- Make the complete pytest suite reliable on supported Python versions and
  operating systems, beginning with the async stall observed in
  `tests/test_scan_integrity.py` on this Windows/Python 3.13 environment.
- Run an isolated wheel build and dependency vulnerability audit in CI with
  controlled network access; pin or constrain dependencies based on the result.

## P2 — next hardening iteration

- Add a CI test matrix that exercises the GitHub Action, package wheel, and
  stdio fixture server on Windows in addition to Linux.
- Add an explicit `--https-only` policy option for remote scans, while retaining
  local-development compatibility as a documented choice.
- Add report-output tests for SARIF, Markdown, HTML, JSON, and diff exports
  using nested directories and file-write failures.

## P3 — maintainability and detection quality

- Introduce property-based tests for recursive JSON Schema traversal, including
  malformed and deeply composed schemas.
- Version and document scoring calibration so CI consumers understand how
  multiple findings affect posture grades.
- Add optional structured logs suitable for CI troubleshooting without exposing
  target-controlled error details or secret material.
