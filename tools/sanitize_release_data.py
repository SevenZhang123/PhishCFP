#!/usr/bin/env python3
"""Create privacy-reduced release copies of PhishCFP URL and record files."""

import argparse
import csv
import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


CANARY_PATTERNS = [
    re.compile(r"\b(?:cfp\.[a-z0-9]{6,}|[a-z0-9]{8,}|secd-test)@example\.com\b", re.IGNORECASE),
    re.compile(r"\b[a-z0-9]{1,}@x\.co\b", re.IGNORECASE),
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


def _sanitize_sensitive_inputs(items):
    sanitized = []
    for item in items or []:
        copy = dict(item)
        if "canary" in copy:
            copy["canary"] = "<redacted-canary>"
        if "frame_url" in copy:
            copy["frame_url"] = clean_target_url(copy["frame_url"])
        sanitized.append(copy)
    return sanitized


def _sanitize_edges(items):
    sanitized = []
    for item in items or []:
        copy = dict(item)
        for key in ("dest", "destination_url"):
            if key in copy:
                copy[key] = clean_endpoint(copy[key])
        sanitized.append(copy)
    return sanitized


def _sanitize_redirects(items):
    sanitized = []
    for item in items or []:
        copy = dict(item)
        for key in ("from", "to", "source", "destination"):
            if key in copy:
                copy[key] = clean_endpoint(copy[key])
        sanitized.append(copy)
    return sanitized


def sanitize_record(record):
    result = dict(record)
    result.pop("rendered_text", None)

    for key in ("url", "final_url", "credential_page_url", "mother_url"):
        if key in result:
            result[key] = clean_target_url(result[key])

    if "sensitive_inputs" in result:
        result["sensitive_inputs"] = _sanitize_sensitive_inputs(result.get("sensitive_inputs"))

    if "credential_flow_edges" in result:
        result["credential_flow_edges"] = _sanitize_edges(result.get("credential_flow_edges"))

    if "tracking" in result and isinstance(result["tracking"], dict):
        tracking = dict(result["tracking"])
        if "sensitive_inputs" in tracking:
            tracking["sensitive_inputs"] = _sanitize_sensitive_inputs(
                tracking.get("sensitive_inputs")
            )
        if "credential_flow_edges" in tracking:
            tracking["credential_flow_edges"] = _sanitize_edges(
                tracking.get("credential_flow_edges")
            )
        if "redirects" in tracking:
            tracking["redirects"] = _sanitize_redirects(tracking.get("redirects"))
        result["tracking"] = tracking

    actions = []
    for item in result.get("form_actions") or []:
        copy = dict(item)
        if "url" in copy:
            copy["url"] = clean_endpoint(copy["url"])
        actions.append(copy)
    if "form_actions" in result:
        result["form_actions"] = actions

    if "redirects" in result:
        result["redirects"] = _sanitize_redirects(result.get("redirects"))

    if "secd" in result and isinstance(result["secd"], dict):
        secd = dict(result["secd"])
        trajectory = []
        for step in secd.get("trajectory") or []:
            step_copy = dict(step)
            for state_key in ("from_state", "to_state"):
                if isinstance(step_copy.get(state_key), dict):
                    state_copy = dict(step_copy[state_key])
                    if "url" in state_copy:
                        state_copy["url"] = clean_target_url(state_copy["url"])
                    if state_copy.get("screenshot_path"):
                        state_copy["screenshot_path"] = "<redacted-path>"
                    step_copy[state_key] = state_copy
            trajectory.append(step_copy)
        if "trajectory" in secd:
            secd["trajectory"] = trajectory
        result["secd"] = secd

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
