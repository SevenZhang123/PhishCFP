"""Run SECD credential-component detection for a single URL."""

from __future__ import annotations

import argparse
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit
from uuid import uuid4

from dotenv import load_dotenv
from playwright.async_api import async_playwright
import yaml

from secd.agent.llm import UsageTracker, track_site
from secd.detector import SECDDetector
from secd.evolution.memory import load_config, project_path
from secd.result import DetectionResult
from secd.storage import append_jsonl, atomic_json


async def run_url(url: str, output_dir: Path, settings: dict) -> dict:
    """Save detection before attempting gated evolution, using a fresh browser context."""
    directory = project_path(output_dir) / uuid4().hex
    detector = SECDDetector(directory, settings)
    tracker = UsageTracker(
        on_request=lambda event: append_jsonl(directory / "llm_requests.jsonl", event)
    )
    result = DetectionResult()
    output = {"url": url, "error": None}
    try:
        with track_site(tracker):
            async with async_playwright() as playwright:
                browser_settings = settings["browser"]
                browser = await playwright.chromium.launch(
                    headless=browser_settings["headless"],
                    chromium_sandbox=sys.platform == "linux" and os.geteuid() != 0,
                )
                try:
                    context = await browser.new_context(
                        viewport=browser_settings["viewport"],
                        device_scale_factor=browser_settings["device_scale_factor"],
                        accept_downloads=False,
                        service_workers="block",
                    )
                    context.set_default_timeout(browser_settings["timeout"])
                    context.set_default_navigation_timeout(
                        browser_settings["navigation_timeout"]
                    )
                    page = await context.new_page()
                    try:
                        await detector.prepare(page)
                        response = await page.goto(
                            url, wait_until=browser_settings["wait_until"]
                        )
                        if response is not None and response.status >= 400:
                            raise RuntimeError(
                                f"Page navigation returned HTTP {response.status}"
                            )
                        result = await detector.detect(page, url)
                    except Exception as error:
                        output["error"] = type(error).__name__
                        checkpoint = directory / "finish_prediction.json"
                        if checkpoint.is_file():
                            saved = json.loads(checkpoint.read_text(encoding="utf-8"))
                            result = DetectionResult(
                                predicted_elements=saved["predicted_elements"],
                                steps_taken=saved["steps_taken"],
                                trajectory=saved["trajectory"],
                                metadata={
                                    "finished_by_agent": True,
                                    "extracted_ids": saved["extracted_ids"],
                                    "initial_query": saved.get("initial_query"),
                                    "explored_from_scratch": saved.get(
                                        "explored_from_scratch", True
                                    ),
                                },
                            )
                        else:
                            result.steps_taken = detector.steps_taken
                    output.update(result.to_dict())
                    atomic_json(directory / "detection.json", output)
                    try:
                        output["evolution"] = await detector.evolve(
                            result, directory.name
                        )
                    except Exception as error:
                        output["evolution"] = {"evolution_error": type(error).__name__}
                    output["usage"] = tracker.snapshot()
                    output["result_path"] = str(directory / "result.json")
                    atomic_json(directory / "result.json", output)
                finally:
                    try:
                        await asyncio.wait_for(browser.close(), timeout=10)
                    except Exception:
                        pass
    finally:
        await detector.close()
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="HTTP(S) URL of a page to inspect")
    parser.add_argument(
        "--model", help="Exact multimodal model name accepted by your API endpoint"
    )
    parser.add_argument(
        "--config", type=Path, help="Path to a complete YAML configuration"
    )
    parser.add_argument("--output", type=Path, default=Path("artifacts/runs"))
    parser.add_argument(
        "--max-steps", type=int, help="Override the dispatched interaction budget"
    )
    args = parser.parse_args()
    parsed = urlsplit(args.url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        parser.error("Supply an absolute HTTP(S) URL")
    if args.max_steps is not None and args.max_steps < 1:
        parser.error("--max-steps must be positive")
    load_dotenv()
    if args.config is None:
        settings = deepcopy(load_config())
    else:
        settings = yaml.safe_load(args.config.read_text(encoding="utf-8"))
    if args.model:
        settings["llm"].update(model_name=args.model, translator_model_name=args.model)
    if args.max_steps is not None:
        settings["agent"]["max_steps_per_task"] = args.max_steps
    result = asyncio.run(run_url(args.url, args.output, settings))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["predicted_elements"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
