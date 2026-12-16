"""Reflect on successful trajectories and optionally persist a MemoryPattern."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
import json
import logging
import re
from typing import Any

from openai import AsyncOpenAI
from pydantic import ValidationError

from secd.action_state.graph import validate_success
from secd.agent.prompts.templates import REFLECTION_SYSTEM_PROMPT
from secd.agent.llm import LLMClient, LLMError, image_content
from secd.evolution.memory import MemoryBank, load_config
from secd.evolution.skills import abstract_step, digest, ui_elements
from secd.schemas import MemoryPattern, TrajectoryStep

logger = logging.getLogger(__name__)


def learning_quality(clean, observed, raw_steps, prediction_count, evidence_complete):
    """Admit short, witnessed paths and prioritize cleanup and known two-step flows."""
    actions = clean[:-1]  # Finish is a prediction event, not a dispatched step.
    quality = dict(clean_path_steps=len(actions), raw_steps=raw_steps, preferred=False)
    if not evidence_complete:
        return dict(quality, admitted=False, reason="unvalidated_finish_evidence")
    terminal = clean[-1]
    extracted = terminal.action.extracted_ids or []
    expected = {
        key
        for key, value in ui_elements(terminal.to_state).items()
        if value.split("/", 1)[0] in {"input", "textarea"}
        and value.rsplit("/", 1)[-1] in {"identifier", "password", "verification-code"}
    }
    if not expected or set(extracted) != expected or len(extracted) != prediction_count:
        return dict(
            quality, admitted=False, reason="incomplete_or_noncredential_selection"
        )
    if not 1 <= len(actions) <= 3:
        return dict(quality, admitted=False, reason="path_length")
    if not all(
        step.feedback.action_dispatched is True
        and step.feedback.success
        and step in observed
        for step in actions
    ):
        return dict(
            quality, admitted=False, reason="recovered_or_undispatched_transition"
        )
    pruned = raw_steps > len(actions)
    signature = [
        (step.action.action_type, abstract_step(step)["target"].rsplit("/", 1)[-1])
        for step in actions
    ]
    typical = False
    if len(signature) == 2:
        first, second = signature
        typical = (
            first == ("input", "identifier")
            and (
                second[0] == "enter"
                or (
                    second[0] == "click"
                    and second[1] in {"continue", "verify", "submit", "login"}
                )
            )
            or first[0] in {"click", "dismiss"}
            and first[1] in {"menu", "account", "login", "agreement"}
            and second[0] == "click"
            and second[1] in {"login", "continue"}
        )
    reason = (
        "pruned_detour"
        if pruned
        else "typical_two_step" if typical else "validated_short_path"
    )
    return dict(quality, admitted=True, reason=reason, preferred=pruned or typical)


class EvolutionEngine:
    def __init__(
        self,
        config: Mapping[str, Any] | None = None,
        *,
        client: AsyncOpenAI | None = None,
        memory_bank: MemoryBank | None = None,
        llm: LLMClient | None = None,
        multimodal: bool = False,
    ) -> None:
        self.config = load_config(config)
        self.client = client
        self.memory_bank = memory_bank
        self.llm = llm
        self.multimodal = multimodal

    async def evolve(
        self,
        trajectory: list[TrajectoryStep],
        *,
        initial_query: str | None = None,
    ) -> MemoryPattern | None:
        """Return an evidence-grounded pattern or None when learning is unavailable.

        An injected memory bank enables automatic persistence. Storage failures
        propagate to the caller. Validation checks trajectory and output contracts
        without claiming that the resulting strategy has been replayed elsewhere."""
        settings = self.config["evolution"]
        if not settings["enabled"]:
            return None
        try:
            validate_success(trajectory)
        except (ValueError, ValidationError):
            logger.warning("Learning rejected: trajectory lacks valid success evidence")
            return None
        content = json.dumps([abstract_step(s) for s in trajectory], ensure_ascii=False)
        owned = self.llm is None
        llm = self.llm or LLMClient(**self.config["llm"], client=self.client)
        try:
            user_content = content
            if self.multimodal:
                # Pair the initial and subsequent states with executed actions for visual evidence.
                states = [trajectory[0].from_state, *(s.to_state for s in trajectory)]
                user_content = [{"type": "text", "text": content}]
                for index, state in enumerate(states):
                    if state.screenshot_path is None:
                        raise ValueError(
                            "Multimodal reflection requires trajectory screenshots"
                        )
                    parts = await image_content(
                        f"Observed state {index}; only executed actions count.",
                        state.screenshot_path,
                    )
                    user_content.extend(parts)
            pattern = await llm.ask_reflection(REFLECTION_SYSTEM_PROMPT, user_content)
        except (LLMError, ValidationError) as exc:
            logger.warning("Reflection request failed: %s", type(exc).__name__)
            return None
        finally:
            if owned:
                await llm.aclose()
        # Use the initial observation's semantic description as the retrieval key when supplied.
        trigger = (
            initial_query.strip()
            if isinstance(initial_query, str) and initial_query.strip()
            else pattern.trigger_context.strip()
        )
        strategy = pattern.suggested_strategy.strip()
        if not trigger or not strategy:
            return None
        if settings["validate_before_publish"]:
            # Keep concrete URLs, domains, accounts and observation-local IDs out of reusable patterns.
            specific = r"https?://|www\.|\b[\w.-]+@[\w.-]+\b|\b[\w-]+\.[a-z]{2,}\b|\[ID:|target_id|extracted_ids"
            if re.search(specific, trigger + "\n" + strategy, re.I):
                logger.warning(
                    "Pattern rejected: site-specific information or element IDs are present"
                )
                return None
        # Assign IDs in the application to prevent model-generated collisions.
        pattern = MemoryPattern(
            pattern_id="pattern_" + digest([trigger, strategy]),
            trigger_context=trigger,
            suggested_strategy=strategy,
        )
        if self.memory_bank is not None:
            await asyncio.to_thread(
                self.memory_bank.save_pattern, pattern, key_text=trigger
            )
        return pattern
