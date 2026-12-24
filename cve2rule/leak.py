"""Pre-push leak scan: host paths, secrets and private identifiers must never reach a tracked file.

Built-in patterns below, plus one regex per line from config/leak-patterns.local.txt (gitignored, so the
private names it lists never get committed). CI runs the built-in patterns; run it locally before a push.
"""
from __future__ import annotations

import re
from pathlib import Path

from .config import ROOT

TEXT_SUFFIXES = {".md", ".py", ".rules", ".json", ".yaml", ".yml", ".toml", ".txt", ".html", ".sh"}
SKIP_DIRS = {".git", "work", "tmp-runner", "__pycache__", ".venv"}
LEAK_PATTERNS = {
    "windows-path": r"\b[A-Za-z]:\\(?!\\)[^\s\"'`<>|]+",
    "home-path": r"(?<![\w.])/(?:home|Users)/[A-Za-z0-9_.-]+/",
    # .test/.example/.invalid/.localhost are reserved (RFC 2606/6761) and can never be a real domain, so
    # the lab's own fixture accounts (e.g. lab-admin@cve2rule.test, kept as reproduction evidence) are not leaks.
    "email": r"[A-Za-z0-9._%+-]+@(?!example\.(?:com|org)|users\.noreply\.github\.com|nist\.gov|mitre\.org|[A-Za-z0-9.-]+\.(?:test|example|invalid|localhost)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "github-token": r"\bgh[pousr]_[A-Za-z0-9]{36,}",
    "anthropic-key": r"\bsk-ant-[A-Za-z0-9_-]{20,}",
    "aws-key": r"\bAKIA[0-9A-Z]{16}\b",
    "private-key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
}


def leak_scan(root: Path = ROOT) -> list[dict]:
    patterns = {k: re.compile(v) for k, v in LEAK_PATTERNS.items()}
    local = ROOT / "config" / "leak-patterns.local.txt"
    if local.exists():
        for i, line in enumerate(local.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip() and not line.startswith("#"):
                patterns[f"local:{i}"] = re.compile(line.strip())
    hits = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if (not path.is_file() or path.suffix not in TEXT_SUFFIXES or ".local." in path.name
                or SKIP_DIRS.intersection(rel.parts) or rel.parts[0] == ".env"):
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for name, rx in patterns.items():
                m = rx.search(line)
                if m:
                    hits.append({"file": rel.as_posix(), "line": n, "pattern": name, "match": m.group(0)[:80]})
    return hits
