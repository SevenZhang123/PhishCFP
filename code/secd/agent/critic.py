"""Diagnose recent ineffective transitions to guide the next planner action."""

from __future__ import annotations

import json

from secd.agent.llm import LLMClient, image_content
from secd.agent.prompts.templates import CRITIC_SYSTEM_PROMPT
from secd.schemas import TrajectoryStep, WebState


class Critic:
    def __init__(self, llm: LLMClient, recent_steps: int = 5) -> None:
        if recent_steps < 1:
            raise ValueError("recent_steps must be positive")
        self.llm = llm
        self.recent_steps = recent_steps

    async def diagnose(
        self, trajectory: list[TrajectoryStep], current_state: WebState
    ) -> str:
        """Retain recent context and flag potentially ineffective actions.

        State changes do not establish detection progress. API failures propagate
        as LLMError rather than entering the diagnostic history as advice."""
        recent = trajectory[-self.recent_steps :]
        records: list[dict[str, object]] = []
        for step in recent:
            unchanged = step.from_state.state_hash == step.to_state.state_hash
            action = step.action.model_dump(mode="json")
            # Omit entered values from diagnostic history to reduce sensitive-data propagation.
            if step.action.action_type == "input":
                action["value"] = "[input value omitted]"
            records.append(
                {
                    "from_url": step.from_state.url,
                    "to_url": step.to_state.url,
                    "action": action,
                    "feedback": step.feedback.model_dump(mode="json"),
                    "state_unchanged": unchanged,
                    "ineffective_candidate": not step.feedback.success or unchanged,
                }
            )

        # Retain changed states so the critic can identify irrelevant navigation branches.
        context = {
            "current_state": current_state.model_dump(exclude={"screenshot_path"}),
            "recent_trajectory": records,
            "note": "Recent trajectory and current observation; image attached when available.",
        }
        return await self.llm.ask_critic(
            system_prompt=CRITIC_SYSTEM_PROMPT,
            user_content=await image_content(
                json.dumps(context, ensure_ascii=False), current_state.screenshot_path
            ),
        )
