#!/usr/bin/env python3
"""Redact credential-collector tokens from copied HTML research artifacts."""

import argparse
import base64
import re
from pathlib import Path


TOKEN_PATTERNS = [
    (
        re.compile(r"(https?://api\.telegram\.org/bot)[0-9]+:[A-Za-z0-9_-]+", re.IGNORECASE),
        r"\1<redacted-token>",
    ),
    (
        re.compile(
            r"(https?://(?:discord(?:app)?\.com)/api/webhooks/)[^\s\"'<>\\]+",
            re.IGNORECASE,
        ),
        r"\1<redacted-webhook>",
    ),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "<redacted-aws-access-key>"),
    (re.compile(r"AIza[0-9A-Za-z_-]{30,}"), "<redacted-google-api-key>"),
]
ATOB_PATTERN = re.compile(r"atob\((['\"])([A-Za-z0-9+/=]{40,})\1\)")


def redact_text(text):
    for pattern, replacement in TOKEN_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redact_atob(match):
    quote, encoded = match.group(1), match.group(2)
    try:
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return match.group(0)
    redacted = redact_text(decoded)
    if redacted == decoded:
        return match.group(0)
    replacement = base64.b64encode(redacted.encode("utf-8")).decode("ascii")
    return f"atob({quote}{replacement}{quote})"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Copied HTML artifact directory")
    args = parser.parse_args()

    changed = 0
    scanned = 0
    for path in args.root.rglob("*.html"):
        scanned += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        redacted = redact_text(text)
        redacted = ATOB_PATTERN.sub(redact_atob, redacted)
        if redacted != text:
            path.write_text(redacted, encoding="utf-8", newline="")
            changed += 1
    print(f"scanned={scanned} changed={changed}")


if __name__ == "__main__":
    main()
