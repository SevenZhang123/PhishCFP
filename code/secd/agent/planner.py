"""Plan a grounded atomic action from observations, memory and diagnostic feedback."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
import re
from typing import TYPE_CHECKING

from openai.types.chat import ChatCompletionContentPartParam

from secd.agent.llm import LLMClient, LLMError, LLMOutputError
from secd.agent.prompts.templates import DOM_TRANSLATION_PROMPT, PLANNER_SYSTEM_PROMPT
from secd.schemas import (
    ActionFeedback,
    AgentAction,
    MacroSkill,
    MemoryPattern,
    WebState,
)

if TYPE_CHECKING:
    from secd.evolution.memory import MemoryBank

# Use the perceiver's line-leading ID format rather than guessing IDs from page text.
ELEMENT_ID_PATTERN = re.compile(r"^\[ID:\s*(\d+)\]\s+<", re.MULTILINE)
OPTIONAL_REFERENCES_RULE = (
    "[CRITICAL RULE]: Retrieved memory strategies and macro-skills are OPTIONAL references for complex "
    "multi-step navigation. If the current page already exposes credential inputs or offers a direct "
    "1-step login trigger, ALWAYS prioritize the shortest direct path and DO NOT mechanically execute "
    "longer macro sequences."
)


class PlanningError(RuntimeError):
    """A planning failure that the calling controller must handle."""


class PlanningOutputExhausted(PlanningError):
    """Structured-output or target validation retries have been exhausted."""


def _skill_for_prompt(skill: MacroSkill) -> dict:
    payload = skill.model_dump(mode="json")
    for action in payload["action_sequence"]:
        if action["target_id"] is not None:
            action["target_id"] = "<REBIND_BY_SEMANTIC_ROLE>"
            semantic = re.match(r"^Target semantic: ([^;]+);", action["thought"])
            if semantic:
                action["target_semantic"] = semantic[1]
    return payload


def _screenshot_data_url(path: Path) -> str:
    """Read an image in a worker thread and select its MIME type from its signature."""
    with path.open("rb") as file:
        data = file.read(20 * 1024 * 1024 + 1)
    if len(data) > 20 * 1024 * 1024:
        raise ValueError("Screenshot exceeds the 20 MiB limit")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        mime = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        mime = "image/jpeg"
    elif data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        mime = "image/webp"
    else:
        raise ValueError("Screenshot must be PNG, JPEG or WebP")
    encoded = base64.b64encode(data).decode("ascii")
    return f"data:{mime};base64,{encoded}"


class Planner:
    def __init__(self, llm: LLMClient, max_output_retries: int = 1) -> None:
        """Bound output corrections separately from LLMClient network retries."""
        if max_output_retries < 0:
            raise ValueError("max_output_retries cannot be negative")
        self.llm = llm
        self.max_output_retries = max_output_retries

    async def plan_with_memory(
        self,
        state: WebState,
        memory_bank: MemoryBank,
        skills: list[MacroSkill],
        feedback: ActionFeedback | None = None,
        critique: str | None = None,
        *,
        top_k: int | None = None,
    ) -> AgentAction:
        """Translate the DOM, retrieve memory and delegate to plan().

        Use this entry point for automatic retrieval. A missing top_k uses the
        memory bank configuration. Request state stays local to this invocation."""
        state = state.model_copy(deep=True)
        if feedback and feedback.new_state_hash != state.state_hash:
            raise PlanningError(
                "Feedback does not match the current observation; observe the page again"
            )
        if top_k is not None and (type(top_k) is not int or top_k < 1):
            raise PlanningError("top_k must be a positive integer or None")
        try:
            semantic_query = await self.llm.ask_dom_translator(
                system_prompt=DOM_TRANSLATION_PROMPT,
                dom_text=state.pruned_dom_text,
                screenshot_path=state.screenshot_path,
            )
        except LLMError as exc:
            raise PlanningError(
                f"DOM translation before retrieval failed: {exc}"
            ) from exc
        try:
            # Run local embedding computation and synchronous Chroma I/O in a worker thread.
            memory = await asyncio.to_thread(
                memory_bank.retrieve, semantic_query, top_k
            )
        except Exception as exc:
            # Cancellation propagates to the caller.
            raise PlanningError(
                f"Long-term memory retrieval failed: {type(exc).__name__}"
            ) from exc
        return await self.plan(
            state=state,
            memory=memory,
            skills=skills,
            feedback=feedback,
            critique=critique,
        )

    async def plan(
        self,
        state: WebState,
        memory: list[MemoryPattern],
        skills: list[MacroSkill],
        feedback: ActionFeedback | None = None,
        critique: str | None = None,
        *,
        blocked_target_ids: set[int] | None = None,
        forbid_backtrack: bool = False,
        finish_only: bool = False,
    ) -> AgentAction:
        """Return a validated AgentAction or raise PlanningError.

        History is supplied through feedback and critique. The planner keeps
        no implicit task history between invocations."""
        if feedback and feedback.new_state_hash != state.state_hash:
            raise PlanningError(
                "Feedback does not match the current observation; observe the page again"
            )

        current_ids = {
            int(value) for value in ELEMENT_ID_PATTERN.findall(state.pruned_dom_text)
        }
        available_skill_names = {item.skill_name for item in skills}
        blocked = current_ids.intersection(blocked_target_ids or ())
        context = {
            "current_state": state.model_dump(
                exclude={"screenshot_path", "visual_variant"}
            ),
            "memory_patterns": [item.model_dump(mode="json") for item in memory],
            "macro_skills": [_skill_for_prompt(item) for item in skills],
            "previous_feedback": feedback.model_dump(mode="json") if feedback else None,
            "critique": critique,
            "has_screenshot": state.screenshot_path is not None,
        }
        if blocked:
            context["blocked_action_target_ids"] = sorted(blocked)
        if forbid_backtrack or finish_only:
            context["action_constraint"] = (
                "Interaction budget ended. Only finish with credential components visible now."
                if finish_only
                else "Just returned from a backtrack. Choose a different route or finish. Do not go back again."
            )
        content: list[ChatCompletionContentPartParam] = [
            {"type": "text", "text": json.dumps(context, ensure_ascii=False)}
        ]
        if state.screenshot_path is not None:
            path = Path(state.screenshot_path)
            if not path.is_absolute():
                path = path.resolve()
            try:
                data_url = await asyncio.to_thread(_screenshot_data_url, path)
            except (OSError, ValueError) as exc:
                # An unreadable declared screenshot must remain a planning error.
                raise PlanningError(
                    "Screenshot is unreadable or unsupported; generate a fresh observation"
                ) from exc
            content.append(
                {
                    "type": "image_url",
                    "image_url": {"url": data_url, "detail": "high"},
                }
            )

        for attempt in range(self.max_output_retries + 1):
            try:
                action = await self.llm.ask_planner(
                    system_prompt=(
                        PLANNER_SYSTEM_PROMPT + "\n\n" + OPTIONAL_REFERENCES_RULE
                        if memory or skills
                        else PLANNER_SYSTEM_PROMPT
                    ),
                    user_content=content,
                )
                # Validate observation-local IDs in addition to the structured-output schema.
                if finish_only and action.action_type != "finish":
                    raise LLMOutputError(
                        "Interaction budget ended. Only finish is allowed"
                    )
                if forbid_backtrack and action.action_type == "go_back":
                    raise LLMOutputError(
                        "Choose a different current target after backtracking, or finish"
                    )
                if action.action_type == "macro" and action.value not in available_skill_names:
                    raise LLMOutputError(
                        f"Unknown macro skill {action.value!r}; choose from {sorted(available_skill_names)}"
                    )
                if action.target_id is not None and action.target_id in blocked:
                    raise LLMOutputError(
                        f"Choose a target outside the abandoned targets {sorted(blocked)}"
                    )
                if action.target_id is not None and action.target_id not in current_ids:
                    raise LLMOutputError(
                        "Action target is absent from the current observation"
                    )
                if action.extracted_ids and not current_ids.issuperset(
                    action.extracted_ids
                ):
                    raise LLMOutputError(
                        "Extracted credential IDs are absent from the current observation"
                    )
                return action
            except LLMOutputError as exc:
                if attempt == self.max_output_retries:
                    raise PlanningOutputExhausted(
                        "Action correction retries exhausted without a valid decision"
                    ) from exc
                # Request a correction without echoing an invalid action or sensitive response text.
                content.append(
                    {
                        "type": "text",
                        "text": (
                            f"Previous action validation failed: {exc}. Follow the action contract and try again. "
                            f"Current available IDs: {sorted(current_ids)}. "
                            f"Available macros: {sorted(available_skill_names)}. "
                            "click/input require a target; enter/dismiss accept an optional target; macro requires an available skill name."
                        ),
                    }
                )
            except LLMError as exc:
                # Propagate provider failures so they cannot become detection or learning evidence.
                raise PlanningError(f"Planning failed: {exc}") from exc
        raise AssertionError("Unreachable: the planning loop executes at least once")
