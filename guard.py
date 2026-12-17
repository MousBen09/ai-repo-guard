#!/usr/bin/env python3
"""
ai-repo-guard: A lightweight CLI tool to audit repositories for exposed secrets,
open-source hygiene, and AI agent instruction files (CLAUDE.md, AGENTS.md).
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import List, Dict

DEFAULT_SECRET_PATTERNS = {
    "OpenAI API Key": r"sk-[a-zA-Z0-9]{20,}",
    "Anthropic API Key": r"sk-ant-[a-zA-Z0-9\-_]{20,}",
    "AWS Access Key ID": r"AKIA[0-9A-Z]{16}",
    "GitHub Token": r"gh[pousr]_[a-zA-Z0-9]{36}",
}

IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
BINARY_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".exe", ".dll", ".pyc"}


def load_custom_rules(root: Path) -> Dict[str, str]:
    config_path = root / ".repoguard.json"
    patterns = dict(DEFAULT_SECRET_PATTERNS)
    if config_path.exists():
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
            custom = data.get("patterns", {})
            if isinstance(custom, dict):
                patterns.update(custom)
        except Exception:
            pass
    return patterns


def scan_file_for_secrets(file_path: Path, patterns: Dict[str, str] = None) -> List[Dict]:
    if patterns is None:
        patterns = DEFAULT_SECRET_PATTERNS
    findings = []
    if file_path.suffix.lower() in BINARY_EXTENSIONS:
        return findings
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings

    for line_no, line in enumerate(content.splitlines(), start=1):
        for name, pattern in patterns.items():
            if re.search(pattern, line):
                findings.append({
                    "type": "SECRET",
                    "severity": "HIGH",
                    "file": str(file_path),
                    "line": line_no,
                    "message": f"Possible {name} detected.",
                })
    return findings


def check_hygiene(root: Path) -> List[Dict]:
    findings = []
    for filename in ("README.md", "LICENSE", ".gitignore"):
        if not (root / filename).exists():
            findings.append({
                "type": "HYGIENE",
                "severity": "MEDIUM",
                "file": str(root / filename),
                "line": 0,
                "message": f"Missing recommended open-source file: {filename}",
            })

    gitignore_path = root / ".gitignore"
    if (root / ".env").exists():
        ignored = False
        if gitignore_path.exists():
            ignored = ".env" in gitignore_path.read_text(encoding="utf-8", errors="ignore")
        if not ignored:
            findings.append({
                "type": "SECURITY",
                "severity": "HIGH",
                "file": str(root / ".env"),
                "line": 0,
                "message": ".env file exists and is not listed in .gitignore!",
            })

    for agent_file in ("CLAUDE.md", "AGENTS.md"):
        path = root / agent_file
        if path.exists():
            lines = len(path.read_text(encoding="utf-8", errors="ignore").splitlines())
            if lines > 200:
                findings.append({
                    "type": "AGENT_CONFIG",
                    "severity": "LOW",
                    "file": str(path),
                    "line": lines,
                    "message": f"{agent_file} is quite long ({lines} lines). Consider trimming redundant instructions.",
                })
    return findings


def audit_repo(path: str) -> List[Dict]:
    root = Path(path).resolve()
    if not root.exists():
        print(f"Error: Path '{root}' does not exist.", file=sys.stderr)
        sys.exit(2)

    patterns = load_custom_rules(root)
    findings = check_hygiene(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.name in ("guard.py", "test_guard.py"):
                continue
            findings.extend(scan_file_for_secrets(fpath, patterns))
    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Audit a repository for exposed secrets, open-source hygiene, and AI agent configs."
    )
    parser.add_argument("path", nargs="?", default=".", help="Path to the repository (default: current directory)")
    parser.add_argument("--json", action="store_true", help="Output findings in JSON format for CI/CD pipelines")
    args = parser.parse_args()

    findings = audit_repo(args.path)
    if args.json:
        print(json.dumps({"issues_count": len(findings), "findings": findings}, indent=2))
    elif not findings:
        print("All checks passed! No issues detected.")
    else:
        print(f"Found {len(findings)} issue(s):\n")
        for item in findings:
            loc = f"{item['file']}:{item['line']}" if item["line"] > 0 else item["file"]
            print(f"[{item['severity']}] ({item['type']}) {loc} -> {item['message']}")

    has_high = any(f["severity"] == "HIGH" for f in findings)
    sys.exit(1 if has_high else 0)


if __name__ == "__main__":
    main()