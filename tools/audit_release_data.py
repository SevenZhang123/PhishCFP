#!/usr/bin/env python3
"""Audit compact release metadata and HTML for unredacted sensitive values."""

from __future__ import annotations

import argparse
import base64
import json
import re
from pathlib import Path


SECRET_PATTERNS = [
    re.compile(r"https?://api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+", re.I),
    re.compile(r"https?://(?:discord(?:app)?\.com)/api/webhooks/[^\s\"'<>\\]+", re.I),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
]
CANARY = re.compile(
    r"\b(?:cfp\.[a-z0-9]{6,}|[a-z0-9]{8,}|secd-test)@example\.com\b", re.I
)
ATOB = re.compile(r"atob\((['\"])([A-Za-z0-9+/=]{40,})\1\)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data_root", nargs="?", type=Path, default=Path("data"))
    args = parser.parse_args()
    root = args.data_root.resolve()
    hits = []
    html_count = 0
    metadata_count = 0

    for path in root.rglob("*.html"):
        html_count += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                hits.append((str(path), "plain", pattern.pattern))
        for match in ATOB.finditer(text):
            try:
                decoded = base64.b64decode(match.group(2), validate=True).decode(
                    "utf-8", errors="replace"
                )
            except ValueError:
                continue
            for pattern in SECRET_PATTERNS:
                if pattern.search(decoded):
                    hits.append((str(path), "decoded-atob", pattern.pattern))

    for suffix in ("*.csv", "*.txt", "*.json"):
        for path in root.rglob(suffix):
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_number, line in enumerate(handle, 1):
                    if not line.strip():
                        continue
                    metadata_count += 1
                    if CANARY.search(line):
                        hits.append((str(path), line_number, "Canary"))
                    for pattern in SECRET_PATTERNS:
                        if pattern.search(line):
                            hits.append((str(path), line_number, pattern.pattern))

    report = {
        "html_files": html_count,
        "metadata_lines": metadata_count,
        "sensitive_hits": len(hits),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if hits:
        print(json.dumps(hits[:20], ensure_ascii=False, indent=2))
        raise SystemExit(1)
    print("Data privacy audit passed.")


if __name__ == "__main__":
    main()
