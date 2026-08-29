#!/usr/bin/env python3
"""End-to-end PhishCFP detector.

Pipeline:
  1. BAPE-based credential input component detection
  2. High-entropy Canary-based credential tracking
  3. Dual-branch collaborative consistency verification
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from playwright.async_api import Browser, async_playwright

from bape import BAPEDetector
from canary_tracking import CredentialTracker
from consistency_verification import (
    BrandEvidence,
    ConsistencyVerifier,
    collect_brand_evidence,
    registrable_domain,
)


DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


@dataclass(slots=True)
class PhishCFPConfig:
    action_budget: int = 7
    navigation_timeout_ms: int = 22_000
    page_budget_seconds: int = 80
    settle_ms: int = 700
    tracking_settle_ms: int = 2_000
    ignore_https_errors: bool = True


class PhishCFPDetector:
    """Compose the three paper modules into a single binary detector."""

    def __init__(self, config: PhishCFPConfig | None = None) -> None:
        self.config = config or PhishCFPConfig()
        self.bape = BAPEDetector(self.config.action_budget, self.config.settle_ms)
        self.verifier = ConsistencyVerifier()

    async def detect_url(self, browser: Browser, url: str) -> dict[str, Any]:
        started = time.perf_counter()
        record: dict[str, Any] = {
            "url": url,
            "final_url": None,
            "credential_page_url": None,
            "status": None,
            "prediction": "error",
            "errors": [],
        }
        context = await browser.new_context(
            user_agent=DEFAULT_USER_AGENT,
            ignore_https_errors=self.config.ignore_https_errors,
            viewport={"width": 1366, "height": 850},
            service_workers="block",
            accept_downloads=False,
        )
        context.set_default_timeout(5_000)
        context.on("dialog", lambda dialog: asyncio.create_task(dialog.dismiss()))
        tracker = CredentialTracker(context, settle_ms=self.config.tracking_settle_ms)
        tracker.install()  # context-level capture begins before the first navigation
        page = await context.new_page()

        try:
            response = await page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=self.config.navigation_timeout_ms,
            )
            record["status"] = response.status if response else None
            await page.wait_for_timeout(self.config.settle_ms)

            bape_result = await self.bape.detect(context, page)
            record["bape"] = bape_result.to_dict()
            record["credential_page_url"] = page.url
            try:
                evidence = await collect_brand_evidence(page)
            except Exception as exc:
                evidence = BrandEvidence("", "", "", "")
                record["errors"].append(f"brand_evidence:{type(exc).__name__}:{str(exc)[:120]}")

            if bape_result.reached_target:
                tracking_result = await tracker.trace(page, bape_result.fields)
            else:
                from canary_tracking import CanaryTrackingResult

                tracking_result = CanaryTrackingResult(
                    redirects=list(tracker.redirects), request_count=len(tracker.requests)
                )
            record["tracking"] = tracking_result.to_dict()

            decision = self.verifier.verify(
                record["credential_page_url"],
                tracking_result.credential_destinations,
                evidence,
            )
            record["consistency"] = decision.to_dict()
            record["prediction"] = decision.label
            record["title"] = evidence.title
            record["og_site_name"] = evidence.og_site_name
            record["favicon_host"] = evidence.favicon_host
            record["claimed_brand"] = decision.claimed_brand
            record["page_etld1"] = registrable_domain(record["credential_page_url"])

            record["sensitive_inputs"] = record["tracking"]["sensitive_inputs"]
            record["credential_flow_edges"] = record["tracking"]["credential_flow_edges"]
            record["destinations"] = [
                {"etld1": destination} for destination in tracking_result.credential_destinations
            ]
            record["claimed_brand_candidates"] = [decision.claimed_brand] if decision.claimed_brand else []
            record["redirects"] = record["tracking"]["redirects"]
            record["actions_used"] = len(bape_result.actions)
            record["observed"] = bool(tracking_result.credential_flow_edges)
        except Exception as exc:
            record["errors"].append(f"{type(exc).__name__}: {str(exc)[:200]}")
        finally:
            record["final_url"] = page.url
            record["elapsed_seconds"] = round(time.perf_counter() - started, 3)
            tracker.close()
            try:
                await asyncio.wait_for(context.close(), timeout=5)
            except (asyncio.TimeoutError, Exception) as exc:
                record["errors"].append(f"context_close:{type(exc).__name__}")
        return record


async def _run(args: argparse.Namespace) -> dict[str, Any]:
    if args.url:
        urls = [args.url]
    else:
        urls = [
            line.strip()
            for line in args.urls.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    if args.limit:
        urls = urls[: args.limit]

    config = PhishCFPConfig(
        action_budget=args.action_budget,
        navigation_timeout_ms=args.navigation_timeout * 1_000,
        page_budget_seconds=args.page_budget,
        settle_ms=args.settle_ms,
        tracking_settle_ms=args.tracking_settle_ms,
    )
    detector = PhishCFPDetector(config)
    semaphore = asyncio.Semaphore(args.concurrency)
    output_lock = asyncio.Lock()
    counts = {"phish": 0, "benign": 0, "error": 0}
    args.out.parent.mkdir(parents=True, exist_ok=True)

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            headless=args.headless,
            args=["--disable-dev-shm-usage", "--disable-gpu"],
        )
        with args.out.open("w", encoding="utf-8") as output:
            async def detect_and_write(target: str) -> None:
                async with semaphore:
                    try:
                        record = await asyncio.wait_for(
                            detector.detect_url(browser, target), timeout=config.page_budget_seconds
                        )
                    except asyncio.TimeoutError:
                        record = {
                            "url": target,
                            "prediction": "error",
                            "errors": ["page_budget_timeout"],
                        }
                    async with output_lock:
                        output.write(json.dumps(record, ensure_ascii=False) + "\n")
                        output.flush()
                        label = record.get("prediction", "error")
                        counts[label if label in counts else "error"] += 1

            await asyncio.gather(*(detect_and_write(target) for target in urls))
        await browser.close()

    summary: dict[str, Any] = {"processed": len(urls), "counts": counts, "output": str(args.out)}
    args.out.with_suffix(args.out.suffix + ".summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--url", help="detect one URL")
    source.add_argument("--urls", type=Path, help="UTF-8 file containing one URL per line")
    parser.add_argument("--out", required=True, type=Path, help="output JSONL path")
    parser.add_argument("--headless", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--action-budget", type=int, default=7, help="BAPE T_max (paper default: 7)")
    parser.add_argument("--navigation-timeout", type=int, default=22, help="seconds")
    parser.add_argument("--page-budget", type=int, default=80, help="end-to-end seconds per URL")
    parser.add_argument("--settle-ms", type=int, default=700)
    parser.add_argument("--tracking-settle-ms", type=int, default=2_000)
    parser.add_argument("--limit", type=int, default=0)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    print(json.dumps(asyncio.run(_run(args)), ensure_ascii=False))


if __name__ == "__main__":
    main()
