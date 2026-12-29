"""Safe, bounded Python source file loader for AST security inspection."""

from __future__ import annotations

from pathlib import Path

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 100


def load_python_sources(target: str | Path) -> dict[str, str]:
    """Load up to MAX_FILES Python files from a file or directory for AST analysis."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Source path not found: {target}")

    sources: dict[str, str] = {}
    if root.is_file():
        if root.suffix == ".py" and root.stat().st_size <= MAX_FILE_BYTES:
            sources[root.name] = root.read_text(encoding="utf-8", errors="replace")
        return sources

    for path in sorted(root.rglob("*.py")):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if len(sources) >= MAX_FILES:
            break
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            rel = path.relative_to(root).as_posix()
            sources[rel] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return sources
