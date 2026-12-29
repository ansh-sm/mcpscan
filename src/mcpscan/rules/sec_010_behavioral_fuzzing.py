"""Rule MCP-SEC-010: Live Behavioral Fuzzing Anomalies."""

from __future__ import annotations

import re
from typing import ClassVar

from mcpscan.models import Confidence, Finding, FindingLocation, ServerManifest, Severity
from mcpscan.rules.base import BaseRule

TRACEBACK_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE),
    re.compile(r'File "[^"]+", line \d+', re.IGNORECASE),
    re.compile(r"\b(?:KeyError|TypeError|ValueError|AttributeError|ZeroDivisionError):"),
]


class BehavioralFuzzingRule(BaseRule):
    """Evaluates live behavioral fuzzing telemetry for stack trace leaks and template evaluation."""

    rule_id = "MCP-SEC-010"
    title = "Live Behavioral Anomaly / Error Disclosure"
    severity = Severity.MEDIUM
    default_confidence = Confidence.HIGH
    description = (
        "Live boundary probing triggered an unhandled exception trace, internal error disclosure, "
        "or unsafe template evaluation in a tool response."
    )
    remediation = (
        "Validate all tool arguments against the declared JSON Schema, catch internal exceptions "
        "gracefully without returning stack traces, and never evaluate user input as templates."
    )
    cwe = "CWE-209"
    owasp_llm = "LLM06: Excessive Agency"

    TRACE_PATTERNS: ClassVar[list[re.Pattern[str]]] = TRACEBACK_PATTERNS

    def evaluate(self, manifest: ServerManifest) -> list[Finding]:
        findings: list[Finding] = []
        seen_keys: set[tuple[str, str]] = set()

        for entry in manifest.fuzz_results:
            tool = str(entry.get("tool", "unknown"))
            probe = str(entry.get("probe", "probe"))
            text = str(entry.get("text", ""))
            exc_name = entry.get("exception")

            # 1. Template evaluation check (e.g. {{7*7}} evaluated to 49)
            if (
                probe == "ssti_canary"
                and "mcpscan_canary_7x9" in text
                and "49" in text
                and "{{7*7}}" not in text
            ):
                key = (tool, "ssti")
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Server-Side Template Evaluation in Tool Response",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            description=(
                                f"Tool '{tool}' evaluated the canary template expression '{{{{7*7}}}}' to '49'."
                            ),
                            remediation=self.remediation,
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool,
                                path=f"fuzz.{probe}",
                            ),
                            cwe="CWE-94",
                            owasp_llm=self.owasp_llm,
                            evidence=text[:200],
                        )
                    )

            # 2. Stack trace / internal exception disclosure
            if any(pat.search(text) for pat in self.TRACE_PATTERNS) or exc_name == "TimeoutError":
                key = (tool, "trace")
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            description=(
                                f"Tool '{tool}' leaked an internal stack trace or timed out on '{probe}'."
                            ),
                            remediation=self.remediation,
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool,
                                path=f"fuzz.{probe}",
                            ),
                            cwe=self.cwe,
                            owasp_llm=self.owasp_llm,
                            evidence=(exc_name or text[:200]),
                        )
                    )

        return findings
