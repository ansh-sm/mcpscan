"""Safe, consistent file output helpers for report writers."""

from pathlib import Path


def write_report_text(output_path: str, content: str) -> None:
    """Write a report as UTF-8, creating explicitly requested parent directories."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
