"""Asynchronous multimodal requests and per-request usage telemetry."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import os
from pathlib import Path
import time
from typing import Any, Callable, Iterator

from openai import AsyncOpenAI, APIConnectionError, APIStatusError
from pydantic import BaseModel, ValidationError

from secd.schemas import AgentAction, MemoryPattern


class LLMError(RuntimeError):
    """A failed or refused request that must propagate to the caller."""


class LLMOutputError(LLMError):
    """An invalid structured response eligible for bounded planner retries."""


@dataclass
class UsageTracker:
    """Accumulate requests for one task, isolated with ContextVar.

    Planner and Translator request durations are summed per planning round,
    including finish rounds. Encoding, Critic, reflection, backoff and local
    validation are excluded. Missing usage remains explicitly unavailable."""

    requests: list[dict[str, Any]] = field(default_factory=list)
    on_request: Callable[[dict[str, Any]], None] | None = None

    def record(self, event: dict[str, Any]) -> None:
        self.requests.append(event)
        if self.on_request:
            self.on_request(event)

    def snapshot(self) -> dict[str, Any]:
        steps: dict[str, float] = {}
        for event in self.requests:
            if (
                event["stage"] in {"planner", "translator"}
                and event.get("step_id") is not None
            ):
                key = str(event["step_id"])
                steps[key] = steps.get(key, 0.0) + event["latency_seconds"]
        result = {
            "prompt_tokens": sum(e.get("prompt_tokens") or 0 for e in self.requests),
            "completion_tokens": sum(
                e.get("completion_tokens") or 0 for e in self.requests
            ),
            "step_llm_latencies": list(steps.values()),
            "usage_complete": all(e["usage_available"] for e in self.requests),
            "requests_without_usage": sum(
                not e["usage_available"] for e in self.requests
            ),
            "llm_request_count": len(self.requests),
        }
        for phase, stages in [
            ("detection", {"planner", "translator", "critic"}),
            ("evolution", {"reflection"}),
        ]:
            events = [e for e in self.requests if e["stage"] in stages]
            for token in ("prompt_tokens", "completion_tokens"):
                result[f"{phase}_{token}"] = sum(e.get(token) or 0 for e in events)
            result[f"{phase}_usage_complete"] = all(
                e["usage_available"] for e in events
            )
            result[f"{phase}_llm_request_count"] = len(events)
        result["usage_by_stage"] = {
            stage: {
                "prompt_tokens": sum(
                    e.get("prompt_tokens") or 0
                    for e in self.requests
                    if e["stage"] == stage
                ),
                "completion_tokens": sum(
                    e.get("completion_tokens") or 0
                    for e in self.requests
                    if e["stage"] == stage
                ),
            }
            for stage in ("planner", "translator", "critic", "reflection")
        }
        return result


_tracker: ContextVar[UsageTracker | None] = ContextVar(
    "secd_usage_tracker", default=None
)
_step: ContextVar[str | None] = ContextVar("secd_planner_step", default=None)


@contextmanager
def track_site(tracker: UsageTracker) -> Iterator[UsageTracker]:
    token = _tracker.set(tracker)
    try:
        yield tracker
    finally:
        _tracker.reset(token)


@contextmanager
def track_step(step_id: str | int) -> Iterator[None]:
    token = _step.set(str(step_id))
    try:
        yield
    finally:
        _step.reset(token)


async def image_content(text: str, screenshot_path: str | None) -> str | list[dict]:
    """Read and encode an image outside request timing, preserving missing-image errors."""
    if screenshot_path is None:
        return text
    # Import lazily to reuse image validation without introducing a circular import.
    from secd.agent.planner import _screenshot_data_url

    path = Path(screenshot_path)
    url = await asyncio.to_thread(_screenshot_data_url, path.resolve())
    return [
        {"type": "text", "text": text},
        {"type": "image_url", "image_url": {"url": url, "detail": "high"}},
    ]


def strict_response_format(model: type[BaseModel]) -> dict:
    """Normalize a Pydantic schema for strict output using public APIs.

    Nullable fields remain required in the response schema."""
    schema = model.model_json_schema()

    def visit(node: Any) -> None:
        if isinstance(node, dict):
            node.pop("default", None)
            if node.get("type") == "object":
                node["additionalProperties"] = False
                node["required"] = list(node.get("properties", {}))
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(schema)
    return {
        "type": "json_schema",
        "json_schema": {"name": model.__name__, "strict": True, "schema": schema},
    }


class LLMClient:
    """Use an exact model name through a Chat Completions-compatible endpoint.

    Disable SDK retries and explicitly time each connection, 408, 409, 429
    or server-error retry. Parsing occurs outside request timing. Durations
    include network transport, inference and any server-side queueing."""

    def __init__(
        self,
        model_name: str = "GPT-6.1-Sol",
        temperature: float | None = 0.2,
        max_tokens: int = 2048,
        timeout_seconds: float = 60,
        max_retries: int = 2,
        api_key_env: str = "OPENAI_API_KEY",
        *,
        client: AsyncOpenAI | None = None,
        translator_model_name: str | None = None,
    ) -> None:
        if max_tokens <= 0 or timeout_seconds <= 0 or max_retries < 0:
            raise ValueError("Invalid LLM budget")
        self.model_name, self.translator_model_name = (
            model_name,
            translator_model_name or model_name,
        )
        self.temperature, self.max_tokens, self.max_retries = (
            temperature,
            max_tokens,
            max_retries,
        )
        self._owns_client = client is None
        if client is None:
            key = os.getenv(api_key_env)
            if not key:
                raise ValueError(f"Missing {api_key_env}")
            client = AsyncOpenAI(
                api_key=key, base_url=os.getenv("OPENAI_BASE_URL") or None
            )
        self._client = client.with_options(timeout=timeout_seconds, max_retries=0)

    async def _request(
        self,
        stage: str,
        system_prompt: str,
        content: Any,
        model: str,
        output: type[BaseModel] | None = None,
    ) -> Any:
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": content},
            ],
            "max_completion_tokens": self.max_tokens,
        }
        if self.temperature is not None:
            kwargs["temperature"] = self.temperature
        if output:
            kwargs["response_format"] = strict_response_format(output)
        for attempt in range(self.max_retries + 1):
            response = None
            error: BaseException | None = None
            # Time one HTTP request, excluding backoff, image encoding and local validation.
            start = time.perf_counter()
            try:
                raw = await self._client.chat.completions.with_raw_response.create(
                    **kwargs
                )
            except BaseException as exc:
                elapsed = time.perf_counter() - start
                error = exc
            else:
                elapsed = time.perf_counter() - start
                try:
                    response = raw.parse()
                except Exception as exc:
                    error = exc
            usage = getattr(response, "usage", None)
            available = (
                usage is not None
                and type(usage.prompt_tokens) is int
                and type(usage.completion_tokens) is int
            )
            tracker = _tracker.get()
            if tracker is not None:
                tracker.record(
                    {
                        "stage": stage,
                        "model_name": model,
                        "response_model": getattr(response, "model", None),
                        "step_id": (
                            _step.get() if stage in {"planner", "translator"} else None
                        ),
                        "attempt": attempt + 1,
                        "latency_seconds": elapsed,
                        "usage_available": available,
                        "prompt_tokens": usage.prompt_tokens if available else None,
                        "completion_tokens": (
                            usage.completion_tokens if available else None
                        ),
                        "error_type": type(error).__name__ if error else None,
                    }
                )
            if error is None:
                break
            if isinstance(error, asyncio.CancelledError):
                raise error
            retryable = isinstance(error, APIConnectionError) or (
                isinstance(error, APIStatusError)
                and (error.status_code in {408, 409, 429} or error.status_code >= 500)
            )
            if retryable and attempt < self.max_retries:
                await asyncio.sleep(min(2**attempt, 8))
                continue
            if not isinstance(error, Exception):
                raise error
            raise LLMError(f"{stage} API failed: {type(error).__name__}") from error
        if not response.choices:
            raise LLMError(f"{stage}: empty choices")
        choice = response.choices[0]
        if choice.message.refusal or choice.finish_reason != "stop":
            raise LLMError(f"{stage}: refused or incomplete ({choice.finish_reason})")
        text = (choice.message.content or "").strip()
        if not text:
            raise LLMOutputError(f"{stage}: empty content")
        if output:
            try:
                return output.model_validate_json(text)
            except ValidationError as exc:
                raise LLMOutputError(f"{stage}: invalid {output.__name__}") from exc
        return text

    async def ask_planner(self, system_prompt: str, user_content: Any) -> AgentAction:
        return await self._request(
            "planner", system_prompt, user_content, self.model_name, AgentAction
        )

    async def ask_critic(self, system_prompt: str, user_content: Any) -> str:
        return await self._request(
            "critic", system_prompt, user_content, self.model_name
        )

    async def ask_dom_translator(
        self, system_prompt: str, dom_text: str, screenshot_path: str | None = None
    ) -> str:
        if not dom_text.strip():
            return "Empty or minimal initial interface"
        return await self._request(
            "translator",
            system_prompt,
            await image_content(dom_text, screenshot_path),
            self.translator_model_name,
        )

    async def ask_reflection(
        self, system_prompt: str, user_content: Any
    ) -> MemoryPattern:
        return await self._request(
            "reflection", system_prompt, user_content, self.model_name, MemoryPattern
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.close()

    async def __aenter__(self) -> LLMClient:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()
