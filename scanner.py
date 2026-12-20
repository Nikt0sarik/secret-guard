#!/usr/bin/env python3
import argparse
import re
import sys
from pathlib import Path

PATTERNS = {
    "OpenAI API Key": re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    "GitHub Token": re.compile(r"gh[pousr]_[a-zA-Z0-9]{36,}"),
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Generic Secret Assignment": re.compile(
        r"(?i)(api_key|secret|password|token)\s*[:=]\s*['\"][a-zA-Z0-9_\-]{12,}['\"]"
    ),
}

IGNORED_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}


def scan_file(path: Path) -> list[tuple[int, str, str]]:
    findings = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS.items():
            if pattern.search(line):
                findings.append((line_no, name, line.strip()[:80]))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan directory for accidentally leaked secrets.")
    parser.add_argument("path", nargs="?", default=".", help="Directory to scan")
    args = parser.parse_args()

    root = Path(args.path)
    total = 0

    for file_path in root.rglob("*"):
        if not file_path.is_file() or any(part in IGNORED_DIRS for part in file_path.parts):
            continue
        for line_no, rule, snippet in scan_file(file_path):
            print(f"[WARN] {file_path}:{line_no} | {rule} | {snippet}")
            total += 1

    print(f"\nScan complete. Potential issues found: {total}")
    return 1 if total > 0 else 0


if __name__ == "__main__":
    sys.exit(main())