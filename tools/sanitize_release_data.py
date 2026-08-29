#!/usr/bin/env python3
"""Create privacy-reduced release copies of PhishCFP URL and record files."""

import argparse
import csv
import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


CANARY_PATTERNS = [
    re.compile(r"cfp\.[a-z0-9]{6,}@example\.com", re.IGNORECASE),
    re.compile(r"\bcfp[a-z0-9]{6,}user\b", re.IGNORECASE),
    re.compile(r"\bCfp[a-z0-9]{6,}Aa9z\b"),
    re.compile(r"\bcfpcanary(?:\s+[a-z0-9]{4}){1,11}\b", re.IGNORECASE),
]


def clean_text(value):
    if not isinstance(value, str):
        return value
    for pattern in CANARY_PATTERNS:
        value = pattern.sub("<redacted-canary>", value)
    value = re.sub(r"bot[0-9]{6,}:[A-Za-z0-9_-]{20,}", "bot<redacted-token>", value)
    return value


def scrub_strings(value):
    if isinstance(value, dict):
        return {key: scrub_strings(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrub_strings(item) for item in value]
    return clean_text(value)


def clean_target_url(value):
    """Keep the target path but remove query parameters, fragments, and userinfo."""
    if not isinstance(value, str) or not value:
        return value
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return value
        host = parts.hostname
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path or "/", "", ""))
    except ValueError:
        return "<redacted-url>"


def clean_endpoint(value):
    """Release only the origin of a captured endpoint; paths can contain collector tokens."""
    if not isinstance(value, str) or not value:
        return value
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return "<redacted-endpoint>"
        host = parts.hostname
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, "/[redacted]", "", ""))
    except ValueError:
        return "<redacted-endpoint>"


def sanitize_record(record):
    result = dict(record)
    result.pop("rendered_text", None)

    for key in ("url", "final_url", "mother_url"):
        if key in result:
            result[key] = clean_target_url(result[key])

    sensitive = []
    for item in result.get("sensitive_inputs") or []:
        copy = dict(item)
        if "canary" in copy:
            copy["canary"] = "<redacted-canary>"
        sensitive.append(copy)
    if "sensitive_inputs" in result:
        result["sensitive_inputs"] = sensitive

    edges = []
    for item in result.get("credential_flow_edges") or []:
        copy = dict(item)
        if "dest" in copy:
            copy["dest"] = clean_endpoint(copy["dest"])
        edges.append(copy)
    if "credential_flow_edges" in result:
        result["credential_flow_edges"] = edges

    actions = []
    for item in result.get("form_actions") or []:
        copy = dict(item)
        if "url" in copy:
            copy["url"] = clean_endpoint(copy["url"])
        actions.append(copy)
    if "form_actions" in result:
        result["form_actions"] = actions

    redirects = []
    for item in result.get("redirects") or []:
        copy = dict(item)
        for key in ("from", "to"):
            if key in copy:
                copy[key] = clean_endpoint(copy[key])
        redirects.append(copy)
    if "redirects" in result:
        result["redirects"] = redirects

    if result.get("errors"):
        result["errors"] = [str(error).split(":", 1)[0] for error in result["errors"]]
    return scrub_strings(result)


def sanitize_jsonl(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with source.open("r", encoding="utf-8", errors="replace") as src, destination.open(
        "w", encoding="utf-8"
    ) as dst:
        for line_number, line in enumerate(src, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"Invalid JSON at {source}:{line_number}: {exc}") from exc
            dst.write(json.dumps(sanitize_record(record), ensure_ascii=False) + "\n")
            count += 1
    return count


def sanitize_csv(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with source.open("r", encoding="utf-8-sig", newline="") as src, destination.open(
        "w", encoding="utf-8", newline=""
    ) as dst:
        reader = csv.DictReader(src)
        writer = csv.DictWriter(dst, fieldnames=reader.fieldnames)
        writer.writeheader()
        for row in reader:
            if "url" in row:
                row["url"] = clean_target_url(row["url"])
            writer.writerow(row)
            count += 1
    return count


def sanitize_urls(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with source.open("r", encoding="utf-8", errors="replace") as src, destination.open(
        "w", encoding="utf-8"
    ) as dst:
        for line in src:
            if line.strip():
                dst.write(clean_target_url(line.strip()) + "\n")
                count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("jsonl", "csv", "urls"):
        child = subparsers.add_parser(command)
        child.add_argument("source", type=Path)
        child.add_argument("destination", type=Path)
    args = parser.parse_args()

    if args.command == "jsonl":
        count = sanitize_jsonl(args.source, args.destination)
    elif args.command == "csv":
        count = sanitize_csv(args.source, args.destination)
    else:
        count = sanitize_urls(args.source, args.destination)
    print(json.dumps({"command": args.command, "rows": count, "output": str(args.destination)}))


if __name__ == "__main__":
    main()
