"""Rule MCP-SEC-009: Python AST Unsafe Sink Inspection."""

from __future__ import annotations

import ast
from typing import ClassVar

from mcpscan.models import Confidence, Finding, FindingLocation, ServerManifest, Severity
from mcpscan.rules.base import BaseRule


def _call_name(node: ast.expr) -> str:
    """Resolve dotted attribute or simple function name from an AST Call node."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_dynamic_sql(node: ast.expr) -> bool:
    """Return True if an expression builds SQL dynamically via f-string, %, +, or .format()."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


class AstUnsafeSinksRule(BaseRule):
    """Inspects Python server source code via AST for dangerous execution and injection sinks."""

    rule_id = "MCP-SEC-009"
    title = "Python AST Unsafe Sink in Server Source"
    severity = Severity.HIGH
    default_confidence = Confidence.HIGH
    description = (
        "Static Python AST inspection detected an unsafe execution sink, insecure deserialization, "
        "or dynamic SQL query construction in the MCP server source code."
    )
    remediation = (
        "Avoid shell=True, os.system, eval/exec, and pickle/yaml.load on untrusted input. "
        "Use parameterized SQL queries and subprocess argument lists without a shell."
    )
    cwe = "CWE-94"
    owasp_llm = "LLM06: Excessive Agency"

    SUBPROCESS_FUNCS: ClassVar[set[str]] = {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
    }
    OS_EXEC_FUNCS: ClassVar[set[str]] = {"os.system", "os.popen"}
    EVAL_FUNCS: ClassVar[set[str]] = {"eval", "exec"}
    PICKLE_FUNCS: ClassVar[set[str]] = {"pickle.loads", "pickle.load"}

    def evaluate(self, manifest: ServerManifest) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, source in manifest.source_files.items():
            try:
                tree = ast.parse(source, filename=rel_path)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue

                name = _call_name(node.func)
                line = getattr(node, "lineno", 0)

                if name in self.SUBPROCESS_FUNCS and any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                ):
                    findings.append(
                        self._make_finding(
                            rel_path,
                            line,
                            Severity.CRITICAL,
                            Confidence.HIGH,
                            f"{name}(..., shell=True) enables OS command injection.",
                            f"{rel_path}:{line} -> {name}(..., shell=True)",
                        )
                    )
                elif name in self.OS_EXEC_FUNCS:
                    findings.append(
                        self._make_finding(
                            rel_path,
                            line,
                            Severity.CRITICAL,
                            Confidence.HIGH,
                            f"{name}() invokes a system shell directly.",
                            f"{rel_path}:{line} -> {name}(...)",
                        )
                    )
                elif name in self.EVAL_FUNCS:
                    findings.append(
                        self._make_finding(
                            rel_path,
                            line,
                            Severity.HIGH,
                            Confidence.HIGH,
                            f"Dynamic code execution via {name}() can lead to arbitrary code execution.",
                            f"{rel_path}:{line} -> {name}(...)",
                        )
                    )
                elif name in self.PICKLE_FUNCS:
                    findings.append(
                        self._make_finding(
                            rel_path,
                            line,
                            Severity.HIGH,
                            Confidence.HIGH,
                            f"Unsafe deserialization via {name}() can execute arbitrary code.",
                            f"{rel_path}:{line} -> {name}(...)",
                        )
                    )
                elif name == "yaml.load" and not any(
                    kw.arg == "Loader"
                    and _call_name(kw.value).endswith(("SafeLoader", "CSafeLoader"))
                    for kw in node.keywords
                ):
                    findings.append(
                        self._make_finding(
                            rel_path,
                            line,
                            Severity.HIGH,
                            Confidence.HIGH,
                            "yaml.load() without SafeLoader allows arbitrary object instantiation.",
                            f"{rel_path}:{line} -> yaml.load(...)",
                        )
                    )
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "execute"
                    and node.args
                    and _is_dynamic_sql(node.args[0])
                ):
                    findings.append(
                        self._make_finding(
                            rel_path,
                            line,
                            Severity.HIGH,
                            Confidence.MEDIUM,
                            "Dynamic string formatting inside .execute() indicates potential SQL injection.",
                            f"{rel_path}:{line} -> .execute(<dynamic string>)",
                        )
                    )

        return findings

    def _make_finding(
        self,
        rel_path: str,
        line: int,
        severity: Severity,
        confidence: Confidence,
        detail: str,
        evidence: str,
    ) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            title=self.title,
            severity=severity,
            confidence=confidence,
            description=detail,
            remediation=self.remediation,
            location=FindingLocation(
                target_type="source",
                target_name=rel_path,
                path=f"line:{line}",
            ),
            cwe=self.cwe,
            owasp_llm=self.owasp_llm,
            evidence=evidence,
        )
