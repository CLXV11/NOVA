#!/usr/bin/env python3
"""Replace the OWNER/REPO placeholders in docs and metadata with your GitHub path.

Usage:  python scripts/set_owner.py YOUR_USER [REPO_NAME]      (REPO_NAME defaults to "phishhunter")
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUFFIXES = {".md", ".yml", ".yaml", ".toml", ".py", ".txt", ".cff"}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache", "dist", "build"}


def main() -> int:
    if not 2 <= len(sys.argv) <= 3 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", sys.argv[1]):
        print(__doc__)
        return 2
    owner = sys.argv[1]
    repo = sys.argv[2] if len(sys.argv) == 3 else "phishhunter"
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", repo):
        print("invalid repository name")
        return 2
    changed = 0
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in SUFFIXES or SKIP_DIRS & set(path.relative_to(ROOT).parts) or path.name == "set_owner.py":
            continue
        text = path.read_text(encoding="utf-8")
        new = text.replace("OWNER/REPO", f"{owner}/{repo}")
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed += 1
    print(f"updated {changed} file(s) -> github.com/{owner}/{repo}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
