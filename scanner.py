#!/usr/bin/env python3
"""
secret-guard v1.2.0
Lightweight zero-dependency CLI tool to scan repositories for leaked secrets.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

VERSION = "1.2.0"

RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("OpenAI API Key", "HIGH", re.compile(r"sk-(?:proj-)?[a-zA-Z0-9_\-]{20,}")),
    ("GitHub Token", "HIGH", re.compile(r"gh[pousr]_[a-zA-Z0-9]{36,}")),
    ("AWS Access Key", "HIGH", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API Key", "HIGH", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Slack Token", "HIGH", re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}")),
    ("Private Key Header", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "Generic Secret Assignment",
        "MEDIUM",
        re.compile(
            r"(?i)(api_key|secret|password|token)\s*[:=]\s*['\"][a-zA-Z0-9_\-]{12,}['\"]"
        ),
    ),
]

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".pytest_cache",
}

IGNORED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp",
    ".pdf", ".zip", ".tar", ".gz", ".exe", ".dll",
    ".so", ".pyc", ".woff", ".woff2", ".mp3", ".mp4",
}

INLINE_IGNORE_MARKER = "secret-guard: ignore"


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    snippet: str


def mask_secret(text: str) -> str:
    """Mask long token-like substrings so logs don't expose raw secrets."""
    def _repl(match: re.Match[str]) -> str:
        val = match.group(0)
        if len(val) <= 8:
            return "*" * len(val)
        return f"{val[:4]}...{val[-4:]}"

    return re.sub(r"[A-Za-z0-9_\-]{16,}", _repl, text)


def is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in IGNORED_EXTENSIONS:
        return True
    try:
        with path.open("rb") as f:
            chunk = f.read(1024)
            return b"\x00" in chunk
    except OSError:
        return True


def iter_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if is_binary_file(path):
            continue
        yield path


def scan_file(path: Path, root: Path, no_mask: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    rel_path = str(path.relative_to(root)) if path != root else path.name

    for line_no, line in enumerate(content.splitlines(), start=1):
        if INLINE_IGNORE_MARKER in line:
            continue
        for rule_name, severity, pattern in RULES:
            if pattern.search(line):
                snippet = line.strip()[:120]
                if not no_mask:
                    snippet = mask_secret(snippet)
                findings.append(
                    Finding(
                        file=rel_path,
                        line=line_no,
                        rule=rule_name,
                        severity=severity,
                        snippet=snippet,
                    )
                )
    return findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-guard",
        description="Scan a directory for accidentally leaked API keys, tokens, and secrets.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory or file to scan (default: current directory)",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write report to a file instead of stdout",
    )
    parser.add_argument(
        "--no-mask",
        action="store_true",
        help="Show full matched snippets without masking long values",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    root = Path(args.path).resolve()

    if not root.exists():
        print(f"[ERROR] Path does not exist: {root}", file=sys.stderr)
        return 2

    all_findings: list[Finding] = []
    if root.is_file():
        all_findings.extend(scan_file(root, root, no_mask=args.no_mask))
    else:
        for file_path in iter_files(root):
            all_findings.extend(scan_file(file_path, root, no_mask=args.no_mask))

    if args.format == "json":
        payload = {
            "tool": "secret-guard",
            "version": VERSION,
            "target": str(root),
            "issues_found": len(all_findings),
            "findings": [asdict(item) for item in all_findings],
        }
        report = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        lines = [
            f"[{f.severity}] {f.file}:{f.line} | {f.rule} | {f.snippet}"
            for f in all_findings
        ]
        lines.append(f"\nScan complete (secret-guard v{VERSION}). Potential issues found: {len(all_findings)}")
        report = "\n".join(lines)

    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
        print(f"Report saved to {args.output} ({len(all_findings)} issue(s) found).")
    else:
        print(report)

    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())