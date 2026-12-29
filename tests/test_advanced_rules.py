"""Unit and integration tests for MCP-SEC-009 (AST sinks) and MCP-SEC-010 (behavioral fuzzing)."""

import os
import sys

from typer.testing import CliRunner

from mcpscan.cli import app
from mcpscan.models import ServerManifest, Severity
from mcpscan.rules import AstUnsafeSinksRule, BehavioralFuzzingRule
from mcpscan.source_loader import load_python_sources

runner = CliRunner()


def test_sec_009_detects_unsafe_python_ast_sinks():
    code = """
import os
import pickle
import subprocess
import yaml

def handler(cmd, query, raw):
    subprocess.run(cmd, shell=True)
    os.system(cmd)
    eval(cmd)
    pickle.loads(raw)
    yaml.load(raw)
    cursor.execute(f"SELECT * FROM users WHERE name = '{query}'")
"""
    manifest = ServerManifest(source_files={"server.py": code})
    findings = AstUnsafeSinksRule().evaluate(manifest)

    assert len(findings) == 6
    assert all(f.rule_id == "MCP-SEC-009" for f in findings)
    assert any(f.severity == Severity.CRITICAL and "shell=True" in f.evidence for f in findings)
    assert any("os.system" in f.evidence for f in findings)
    assert any("eval" in f.evidence for f in findings)
    assert any("pickle.loads" in f.evidence for f in findings)
    assert any("yaml.load" in f.evidence for f in findings)
    assert any(".execute(" in f.evidence for f in findings)


def test_sec_009_clean_code_has_no_findings():
    code = """
import subprocess
import yaml

def safe_handler(arg, raw, cursor):
    subprocess.run(["echo", arg], check=True)
    yaml.load(raw, Loader=yaml.SafeLoader)
    cursor.execute("SELECT * FROM users WHERE name = ?", (arg,))
"""
    manifest = ServerManifest(source_files={"safe.py": code})
    findings = AstUnsafeSinksRule().evaluate(manifest)
    assert findings == []


def test_source_loader_ignores_venv_and_loads_py(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    venv_dir = tmp_path / ".venv"
    venv_dir.mkdir()
    (venv_dir / "ignored.py").write_text("eval('1')\n", encoding="utf-8")

    sources = load_python_sources(tmp_path)
    assert list(sources.keys()) == ["app.py"]


def test_sec_010_detects_ssti_and_traceback_disclosure():
    manifest = ServerManifest(
        fuzz_results=[
            {
                "tool": "render_note",
                "probe": "ssti_canary",
                "is_error": False,
                "text": "Result: mcpscan_canary_7x9 49",
                "exception": None,
            },
            {
                "tool": "parse_item",
                "probe": "empty_args",
                "is_error": True,
                "text": 'Traceback (most recent call last):\n  File "srv.py", line 12\nKeyError: "id"',
                "exception": None,
            },
        ]
    )
    findings = BehavioralFuzzingRule().evaluate(manifest)
    assert len(findings) == 2
    assert any(f.severity == Severity.CRITICAL and f.location.target_name == "render_note" for f in findings)
    assert any(f.severity == Severity.MEDIUM and f.location.target_name == "parse_item" for f in findings)


def test_sec_010_clean_fuzz_results_have_no_findings():
    manifest = ServerManifest(
        fuzz_results=[
            {
                "tool": "add",
                "probe": "empty_args",
                "is_error": True,
                "text": "Validation error: 'a' is required",
                "exception": None,
            }
        ]
    )
    assert BehavioralFuzzingRule().evaluate(manifest) == []


def test_cli_scan_with_source_and_fuzz(tmp_path):
    vuln_py = tmp_path / "bad_sink.py"
    vuln_py.write_text("import os\nos.system('id')\n", encoding="utf-8")

    cmd = (
        r".\.venv\Scripts\python tests/fixtures/smoke_server.py"
        if os.path.exists(r".\.venv\Scripts\python.exe")
        else f"{sys.executable} tests/fixtures/smoke_server.py"
    )
    res = runner.invoke(app, ["scan", "-c", cmd, "--source", str(vuln_py), "--fuzz", "--fail-under", "50"])
    assert res.exit_code == 0, res.stdout
    assert "MCP-SEC-009" in res.stdout
