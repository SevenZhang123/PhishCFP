#!/usr/bin/env python3
"""End-to-end PhishCFP detector.

Pipeline:
  1. SECD-based credential input component detection
  2. High-entropy Canary-based credential tracking
  3. Dual-branch collaborative consistency verification
"""

from __future__ import annotations

import argparse
import asyncio
from copy import deepcopy
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
import time
from typing import Any
from uuid import uuid4

_CODE_DIR = Path(__file__).resolve().parent
if str(_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(_CODE_DIR))

from playwright.async_api import Browser, async_playwright
import yaml

from canary_tracking import (
    CanaryTrackingResult,
    CredentialTracker,
    extract_credential_fields,
)
from consistency_verification import (
    BrandEvidence,
    ConsistencyVerifier,
    collect_brand_evidence,
    registrable_domain,
)
from secd.agent.llm import LLMClient, UsageTracker, track_site
from secd.detector import SECDDetector
from secd.evolution.memory import MemoryBank, load_config, project_path
from secd.evolution.skills import SkillLibrary
from secd.result import DetectionResult
from secd.storage import append_jsonl


DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


@dataclass(slots=True)
class PhishCFPConfig:
    action_budget: int | None = None
    navigation_timeout_ms: int = 30_000
    page_budget_seconds: int = 120
    settle_ms: int = 1_500
    tracking_settle_ms: int = 2_000
    ignore_https_errors: bool = True
    model_name: str | None = None
    secd_config_path: Path | None = None
    secd_work_dir: Path = Path("artifacts/secd_runs")
    evolution_enabled: bool | None = None


def _build_secd_settings(config: PhishCFPConfig) -> dict[str, Any]:
    if config.secd_config_path is not None:
        settings = yaml.safe_load(config.secd_config_path.read_text(encoding="utf-8"))
        settings = deepcopy(load_config(settings))
    else:
        settings = deepcopy(load_config())
    if config.model_name:
        settings["llm"].update(
            model_name=config.model_name,
            translator_model_name=config.model_name,
        )
    if config.action_budget is not None:
        if config.action_budget < 1:
            raise ValueError("action_budget / max_steps must be a positive integer")
        settings["agent"]["max_steps_per_task"] = config.action_budget
    if config.evolution_enabled is not None:
        settings["evolution"]["enabled"] = config.evolution_enabled
    settings["browser"]["navigation_timeout"] = config.navigation_timeout_ms
    return settings


class PhishCFPDetector:
    """Compose the three paper modules into a single binary detector."""

    def __init__(
        self,
        config: PhishCFPConfig | None = None,
        *,
        llm: LLMClient | None = None,
    ) -> None:
        self.config = config or PhishCFPConfig()
        self.secd_settings = _build_secd_settings(self.config)
        self.verifier = ConsistencyVerifier()
        self._owns_llm = llm is None
        self._llm = llm
        self._memory: MemoryBank | None = None
        self._skills: SkillLibrary | None = None
        self._evolution_lock = asyncio.Lock()

    def _ensure_secd_resources(self) -> tuple[LLMClient, MemoryBank | None, SkillLibrary | None]:
        if self._llm is None:
            self._llm = LLMClient(**self.secd_settings["llm"])
        if self.secd_settings["evolution"].get("enabled", True):
            if self._memory is None:
                self._memory = MemoryBank(self.secd_settings)
            if self._skills is None:
                self._skills = SkillLibrary(self.secd_settings)
        return self._llm, self._memory, self._skills

    async def close(self) -> None:
        """Close the shared SECD LLM client if owned by this detector."""
        if self._owns_llm and self._llm is not None:
            await self._llm.aclose()
            self._llm = None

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
        browser_settings = self.secd_settings["browser"]
        context = await browser.new_context(
            user_agent=DEFAULT_USER_AGENT,
            ignore_https_errors=self.config.ignore_https_errors,
            viewport=browser_settings.get("viewport", {"width": 1366, "height": 900}),
            device_scale_factor=browser_settings.get("device_scale_factor", 1.0),
            service_workers="block",
            accept_downloads=False,
        )
        context.set_default_timeout(browser_settings.get("timeout", 10_000))
        context.set_default_navigation_timeout(self.config.navigation_timeout_ms)
        context.on("dialog", lambda dialog: asyncio.create_task(dialog.dismiss()))
        tracker = CredentialTracker(context, settle_ms=self.config.tracking_settle_ms)
        tracker.install()  # context-level capture begins before the first navigation
        page = await context.new_page()
        target_page = page

        task_id = uuid4().hex
        task_work_dir = project_path(self.config.secd_work_dir) / task_id
        secd_detector: SECDDetector | None = None
        usage_tracker = UsageTracker(
            on_request=lambda event: append_jsonl(task_work_dir / "llm_requests.jsonl", event)
        )

        try:
            llm, memory, skills = self._ensure_secd_resources()
            secd_detector = SECDDetector(
                task_work_dir,
                self.secd_settings,
                llm=llm,
                memory=memory,
                skills=skills,
            )
            await secd_detector.prepare(page)

            response = await page.goto(
                url,
                wait_until=browser_settings.get("wait_until", "domcontentloaded"),
                timeout=self.config.navigation_timeout_ms,
            )
            record["status"] = response.status if response else None
            await page.wait_for_timeout(self.config.settle_ms)

            secd_result = DetectionResult(endpoint_page=page)
            stop_reason = "no_credential_input_detected"
            with track_site(usage_tracker):
                try:
                    secd_result = await secd_detector.detect(page, url)
                except Exception as exc:
                    record["errors"].append(f"secd_detect:{type(exc).__name__}:{str(exc)[:160]}")
                    checkpoint = task_work_dir / "finish_prediction.json"
                    if checkpoint.is_file():
                        saved = json.loads(checkpoint.read_text(encoding="utf-8"))
                        secd_result = DetectionResult(
                            predicted_elements=saved["predicted_elements"],
                            steps_taken=saved["steps_taken"],
                            endpoint_page=page,
                            trajectory=saved["trajectory"],
                            metadata={
                                "finished_by_agent": True,
                                "extracted_ids": saved["extracted_ids"],
                                "initial_query": saved.get("initial_query"),
                                "explored_from_scratch": saved.get("explored_from_scratch", True),
                            },
                        )
                    else:
                        secd_result.steps_taken = secd_detector.steps_taken

            if secd_result.endpoint_page is not None and not secd_result.endpoint_page.is_closed():
                target_page = secd_result.endpoint_page
            record["credential_page_url"] = target_page.url

            try:
                evidence = await collect_brand_evidence(target_page)
            except Exception as exc:
                evidence = BrandEvidence("", "", "", "")
                record["errors"].append(f"brand_evidence:{type(exc).__name__}:{str(exc)[:120]}")

            extracted_ids = [
                int(item)
                for item in (secd_result.metadata.get("extracted_ids") or [])
                if isinstance(item, int)
            ]
            fields = []
            if extracted_ids:
                try:
                    fields = await extract_credential_fields(target_page, extracted_ids)
                except Exception as exc:
                    record["errors"].append(f"field_extract:{type(exc).__name__}:{str(exc)[:120]}")

            if fields:
                stop_reason = "credential_input_exposed"
                tracking_result = await tracker.trace(target_page, fields)
            else:
                if secd_result.metadata.get("finished_by_agent"):
                    stop_reason = "no_fillable_credential_field"
                elif secd_result.steps_taken >= self.secd_settings["agent"]["max_steps_per_task"]:
                    stop_reason = "action_budget_exhausted"
                tracking_result = CanaryTrackingResult(
                    redirects=list(tracker.redirects),
                    request_count=len(tracker.requests),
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

            evolution_status: dict[str, Any] = {"evolution_triggered": False}
            if self.secd_settings["evolution"].get("enabled", True):
                with track_site(usage_tracker):
                    try:
                        async with self._evolution_lock:
                            evolution_status = await secd_detector.evolve(secd_result, task_id)
                    except Exception as exc:
                        evolution_status = {"evolution_error": f"{type(exc).__name__}:{str(exc)[:120]}"}

            record["secd"] = {
                "reached_target": bool(fields),
                "finished_by_agent": bool(secd_result.metadata.get("finished_by_agent")),
                "steps_taken": secd_result.steps_taken,
                "extracted_ids": extracted_ids,
                "predicted_elements": secd_result.predicted_elements,
                "fields": [asdict(item) for item in fields],
                "trajectory": secd_result.trajectory,
                "metadata": secd_result.metadata,
                "evolution": evolution_status,
                "usage": usage_tracker.snapshot(),
                "stop_reason": stop_reason,
            }

            record["sensitive_inputs"] = record["tracking"]["sensitive_inputs"]
            record["credential_flow_edges"] = record["tracking"]["credential_flow_edges"]
            record["destinations"] = [
                {"etld1": destination} for destination in tracking_result.credential_destinations
            ]
            record["claimed_brand_candidates"] = [decision.claimed_brand] if decision.claimed_brand else []
            record["redirects"] = record["tracking"]["redirects"]
            record["actions_used"] = secd_result.steps_taken
            record["observed"] = bool(tracking_result.credential_flow_edges)
        except Exception as exc:
            record["errors"].append(f"{type(exc).__name__}: {str(exc)[:200]}")
        finally:
            try:
                record["final_url"] = target_page.url
            except Exception:
                record["final_url"] = record["credential_page_url"]
            record["elapsed_seconds"] = round(time.perf_counter() - started, 3)
            tracker.close()
            if secd_detector is not None:
                await secd_detector.close()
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
        action_budget=args.max_steps,
        navigation_timeout_ms=args.navigation_timeout * 1_000,
        page_budget_seconds=args.page_budget,
        settle_ms=args.settle_ms,
        tracking_settle_ms=args.tracking_settle_ms,
        model_name=args.model,
        secd_config_path=args.secd_config,
        secd_work_dir=args.secd_work_dir,
        evolution_enabled=args.evolution,
    )
    detector = PhishCFPDetector(config)
    semaphore = asyncio.Semaphore(args.concurrency)
    output_lock = asyncio.Lock()
    counts = {"phish": 0, "benign": 0, "error": 0}
    args.out.parent.mkdir(parents=True, exist_ok=True)

    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(
                headless=args.headless,
                args=["--disable-dev-shm-usage", "--disable-gpu"],
            )
            try:
                with args.out.open("w", encoding="utf-8") as output:
                    async def detect_and_write(target: str) -> None:
                        async with semaphore:
                            try:
                                record = await asyncio.wait_for(
                                    detector.detect_url(browser, target),
                                    timeout=config.page_budget_seconds,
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
            finally:
                await browser.close()
    finally:
        await detector.close()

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
    parser.add_argument(
        "--max-steps",
        "--action-budget",
        dest="max_steps",
        type=int,
        default=None,
        help="SECD interaction budget per URL (default: from SECD config, 20)",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="multimodal LLM model name accepted by your OpenAI-compatible API endpoint",
    )
    parser.add_argument(
        "--secd-config",
        type=Path,
        default=None,
        help="optional path to a custom SECD YAML configuration file",
    )
    parser.add_argument(
        "--secd-work-dir",
        type=Path,
        default=Path("artifacts/secd_runs"),
        help="directory for per-URL SECD observation and trajectory artifacts",
    )
    parser.add_argument(
        "--evolution",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="enable or disable SECD online self-evolution (default: from SECD config)",
    )
    parser.add_argument("--navigation-timeout", type=int, default=30, help="seconds")
    parser.add_argument("--page-budget", type=int, default=120, help="end-to-end seconds per URL")
    parser.add_argument("--settle-ms", type=int, default=1_500)
    parser.add_argument("--tracking-settle-ms", type=int, default=2_000)
    parser.add_argument("--limit", type=int, default=0)
    return parser


def main() -> None:
    try:
        from dotenv import load_dotenv

        load_dotenv()
    except ImportError:
        pass
    args = build_parser().parse_args()
    print(json.dumps(asyncio.run(_run(args)), ensure_ascii=False))


if __name__ == "__main__":
    main()
