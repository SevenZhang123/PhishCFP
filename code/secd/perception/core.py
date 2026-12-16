"""Extract interactive Accessibility Tree (ATree) controls, annotate screenshots and construct WebState."""

from __future__ import annotations

import asyncio
import hashlib
import html
import json
import logging
import weakref
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

from secd.schemas import DOMElement, WebState

if TYPE_CHECKING:
    from PIL.Image import Image

logger = logging.getLogger(__name__)

# Keep a stable attribute order so unrelated style and class changes do not alter hashes.
TEXT_ATTRIBUTES = (
    "role",
    "type",
    "name",
    "aria-label",
    "title",
    "placeholder",
    "autocomplete",
    "inputmode",
    "required",
    "readonly",
    "aria-disabled",
    "aria-expanded",
    "aria-checked",
    "aria-selected",
    "data-atree-group",
    "data-agent-filled",
    "data-agent-selected",
)


class _NavigationDuringPerception(RuntimeError):
    pass


class WebPerceiver:
    """Save a unique screenshot per observation and serialize observations per page."""

    def __init__(
        self,
        artifacts_dir: str | Path = "artifacts/runs",
        screenshot_timeout_ms: int = 10_000,
        *,
        track_visual_progress: bool = False,
    ) -> None:
        if screenshot_timeout_ms <= 0:
            raise ValueError("screenshot_timeout_ms must be positive")
        directory = Path(artifacts_dir)
        self.artifacts_dir = directory.expanduser().resolve()
        self.screenshot_timeout_ms = screenshot_timeout_ms
        self.track_visual_progress = track_visual_progress
        self._visual_samples: dict[str, list[tuple[Image, str]]] = {}
        script_path = Path(__file__).parent / "js_snippets" / "dom_marker.js"
        self._script = script_path.read_text(encoding="utf-8")
        self._prepared: weakref.WeakSet[Page] = weakref.WeakSet()
        self._locks: weakref.WeakKeyDictionary[Page, asyncio.Lock] = (
            weakref.WeakKeyDictionary()
        )

    async def prepare(self, page: Page) -> None:
        """Inject before navigation to record subsequently registered click listeners.

        perceive() also prepares the page, but cannot recover earlier listeners.
        The initialization script runs again on subsequent page navigations."""
        if page not in self._prepared:
            await page.add_init_script(script=self._script)
            self._prepared.add(page)
        # Prepare the current document too; the script avoids wrapping listeners twice.
        await page.evaluate(self._script)

    @staticmethod
    def _to_atree_text(elements: list[DOMElement]) -> str:
        """Format visible interactive controls as a compact Accessibility Tree (ATree) representation."""
        lines: list[str] = []
        for element in elements:
            attributes = []
            for name in TEXT_ATTRIBUTES:
                if name in element.attributes:
                    value = " ".join(element.attributes[name].split())[:160]
                    attributes.append(f'{name}="{html.escape(value, quote=True)}"')
            suffix = " " + " ".join(attributes) if attributes else ""
            text = html.escape(" ".join((element.text or "").split())[:240])
            lines.append(
                f"[ID: {element.agent_id}] <{element.tag_name}{suffix}>"
                f"{text}</{element.tag_name}>"
            )
        return "\n".join(lines)

    @staticmethod
    async def _collect_atree_outline(page: Page) -> str:
        """Collect a compact Accessibility Tree summary via Playwright when available."""
        accessibility = getattr(page, "accessibility", None)
        if accessibility is None:
            return ""
        try:
            snapshot = await asyncio.wait_for(
                accessibility.snapshot(interesting_only=True), timeout=3
            )
        except Exception:
            return ""
        if not isinstance(snapshot, dict):
            return ""
        nodes: list[str] = []

        def walk(node: dict, depth: int = 0) -> None:
            if len(nodes) >= 64:
                return
            role = str(node.get("role") or "").strip()
            name = " ".join(str(node.get("name") or "").split())[:80]
            if role and role not in {"RootWebArea", "none", "generic"}:
                prefix = "  " * min(depth, 4)
                nodes.append(f"{prefix}{role}: {name}" if name else f"{prefix}{role}")
            for child in node.get("children") or ():
                if isinstance(child, dict):
                    walk(child, depth + 1)

        walk(snapshot)
        return "\n".join(nodes)

    async def perceive(self, page: Page, url: str) -> WebState:
        """Observe an already loaded page, preferring its current URL.

        The caller navigates and requests a fresh observation after each action.
        Screenshot failures propagate rather than returning a missing image path."""
        lock = self._locks.setdefault(page, asyncio.Lock())
        async with lock:
            for attempt in range(3):
                try:
                    return await self._perceive_once(page, url)
                except (
                    PlaywrightError,
                    TimeoutError,
                    _NavigationDuringPerception,
                ) as exc:
                    retryable = isinstance(
                        exc,
                        (
                            PlaywrightTimeoutError,
                            TimeoutError,
                            _NavigationDuringPerception,
                        ),
                    )
                    if not retryable and "Execution context was destroyed" not in str(
                        exc
                    ):
                        raise
                    if attempt == 2 or page.is_closed():
                        raise
                    await asyncio.sleep(1)
        raise AssertionError("Perception retry loop exhausted")

    async def _perceive_once(self, page: Page, url: str) -> WebState:
        await self.prepare(page)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        screenshot_path = self.artifacts_dir / f"observation_{uuid4().hex}.png"
        document_url = page.url
        observed_url = document_url if document_url != "about:blank" else url
        cleanup_error = None
        try:
            raw_elements = await page.evaluate("() => window.markAndExtractDOM()")
            elements = [
                DOMElement(
                    agent_id=item["id"],
                    tag_name=item["tag_name"],
                    attributes=item["attributes"],
                    text=item.get("text") or None,
                    is_visible=True,
                )
                for item in raw_elements
            ]
            dom_text = self._to_atree_text(elements)
            atree_outline = await self._collect_atree_outline(page)
            if atree_outline:
                dom_text = f"{dom_text}\n[ATree]\n{atree_outline}" if dom_text else f"[ATree]\n{atree_outline}"
            await page.screenshot(
                path=str(screenshot_path),
                full_page=False,
                timeout=self.screenshot_timeout_ms,
            )
        finally:
            # Remove overlays after validation or screenshot errors while retaining element IDs.
            try:
                await asyncio.wait_for(
                    page.evaluate("() => window.clearAgentMarks?.()"), timeout=8
                )
            except (PlaywrightError, TimeoutError) as exc:
                cleanup_error = exc
                # A closed or navigating page may discard its context; preserve the original error.
                logger.warning(
                    "Page context changed before annotation cleanup", exc_info=True
                )
        if page.url != document_url or (
            cleanup_error and "Execution context was destroyed" in str(cleanup_error)
        ):
            raise _NavigationDuringPerception(
                "Navigation occurred during perception; observe the new page again"
            )

        # Encode URL and DOM boundaries explicitly to avoid ambiguous string concatenation.
        payload = json.dumps(
            [observed_url, dom_text], ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        state_hash = hashlib.md5(payload, usedforsecurity=False).hexdigest()
        visual_variant = None
        if self.track_visual_progress:
            visual_variant = await asyncio.to_thread(
                self._visual_variant, state_hash, screenshot_path
            )
            state_hash = hashlib.sha256(
                f"{state_hash}:{visual_variant}".encode()
            ).hexdigest()
        return WebState(
            url=observed_url,
            state_hash=state_hash,
            pruned_dom_text=dom_text,
            screenshot_path=str(screenshot_path),
            visual_variant=visual_variant,
        )

    def _visual_variant(self, state_hash: str, path: Path) -> str:
        from PIL import Image, ImageChops

        with Image.open(path) as image:
            sample = image.convert("RGB").resize((32, 24), Image.Resampling.BOX)
        variants = self._visual_samples.setdefault(state_hash, [])
        for previous, variant in variants:
            difference = ImageChops.difference(sample, previous)
            changed = sum(max(pixel) >= 28 for pixel in difference.getdata())
            if changed < 0.12 * 32 * 24:
                return variant
        variant = hashlib.sha256(sample.tobytes()).hexdigest()
        variants.append((sample, variant))
        return variant
