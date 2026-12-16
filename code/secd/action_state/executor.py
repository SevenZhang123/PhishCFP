"""Map AgentAction objects to asynchronous browser operations."""

from __future__ import annotations

from collections.abc import Callable

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

from secd.schemas import AgentAction


class ActionExecutor:
    """Execute actions with bounded waits and preserve page-level timeout settings."""

    def __init__(
        self,
        timeout_ms: int = 10_000,
        navigation_timeout_ms: int = 30_000,
        network_idle_timeout_ms: int = 3_000,
    ) -> None:
        if min(timeout_ms, navigation_timeout_ms, network_idle_timeout_ms) <= 0:
            raise ValueError("timeouts must be positive")
        self.timeout_ms = timeout_ms
        self.navigation_timeout_ms = navigation_timeout_ms
        self.network_idle_timeout_ms = network_idle_timeout_ms

    async def execute(self, page: Page, action: AgentAction) -> tuple[bool, str]:
        """Return execution status without asserting progress toward detection."""
        ok, message, _ = await self.execute_with_dispatch(page, action)
        return ok, message

    async def execute_with_dispatch(
        self,
        page: Page,
        action: AgentAction,
        *,
        on_dispatch: Callable[[], None] | None = None,
    ) -> tuple[bool, str, bool]:
        """Record browser dispatch even when the subsequent operation times out."""
        executed = False
        dispatched = False
        try:
            action = AgentAction.model_validate(action.model_dump())
            if action.action_type == "finish":
                return True, "Finish received; no browser action was dispatched", False
            if action.action_type == "macro":
                return False, "Macro actions must be expanded by the runtime dispatcher", False
            if page.is_closed():
                return False, "Action failed: the page is closed", False

            locator = (
                page.locator(f"[data-agent-id='{action.target_id}']")
                if action.target_id is not None
                else None
            )
            dispatched = True
            if on_dispatch is not None:
                on_dispatch()
            if action.action_type == "click":
                await locator.click(timeout=self.timeout_ms)
            elif action.action_type == "input":
                await locator.fill(action.value, timeout=self.timeout_ms)
            elif action.action_type == "enter":
                if locator is not None:
                    await locator.press("Enter", timeout=self.timeout_ms)
                else:
                    await page.keyboard.press("Enter")
            elif action.action_type == "dismiss":
                if locator is not None:
                    await locator.click(timeout=self.timeout_ms)
                else:
                    await page.keyboard.press("Escape")
            elif action.action_type == "go_back":
                await page.go_back(
                    wait_until="domcontentloaded", timeout=self.navigation_timeout_ms
                )
                # Same-document history navigation can return no response and keep the same URL.
                # The next observation determines whether the previous state was actually restored.

            executed = True
            try:
                await page.wait_for_load_state(
                    "networkidle", timeout=self.network_idle_timeout_ms
                )
            except PlaywrightTimeoutError:
                # A long-lived connection timeout must not cause a completed action to be repeated.
                return (
                    True,
                    "Action completed; network-idle wait timed out. Observe the page again",
                    dispatched,
                )
            return (
                True,
                "Action completed and network is idle. Observe the page to assess progress",
                dispatched,
            )
        except PlaywrightTimeoutError as exc:
            return (
                False,
                f"Action timed out; the element may be missing, obscured or unavailable: {str(exc)[:600]}",
                dispatched,
            )
        except PlaywrightError as exc:
            stage = (
                "Action completed but the subsequent wait failed"
                if executed
                else "Browser action failed"
            )
            return executed, f"{stage}: {str(exc)[:600]}", dispatched
        except Exception as exc:
            # Normalize argument, scroll-direction and runtime failures into execution feedback.
            return (
                executed,
                f"Action processing error ({type(exc).__name__}): {str(exc)[:600]}",
                dispatched,
            )
