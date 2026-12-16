"""Shared SECD data contracts for Python 3.10+ and Pydantic 2.

Modules exchange these models. Validate inputs with model_validate() and
serialize them with model_dump(mode='json') or model_dump_json()."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class SECDModel(BaseModel):
    """Reject unknown fields and implicit conversions at module boundaries."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        validate_default=True,
        # Preserve meaningful whitespace in input text.
        str_strip_whitespace=False,
    )


class DOMElement(SECDModel):
    """A pruned interactive element with an observation-local agent ID."""

    agent_id: int = Field(
        ge=0,
        description="Nonnegative observation-local identifier used to ground actions.",
    )
    tag_name: str = Field(
        min_length=1,
        description="DOM tag name, such as input, button, a or textarea.",
    )
    attributes: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Retained DOM attributes with string values. Present HTML boolean attributes may have empty values."
        ),
    )
    text: str | None = Field(
        default=None,
        description="Associated readable text, or null when unavailable.",
    )
    is_visible: bool = Field(
        description="Visibility at collection time. Clickability and occlusion are separate properties.",
    )


class WebState(SECDModel):
    """A page observation identified by normalized URL, Accessibility Tree and optional visual state."""

    url: str = Field(
        min_length=1,
        description="Full URL of the observed page.",
    )
    state_hash: str = Field(
        min_length=1,
        description=(
            "Fingerprint of normalized URL and Accessibility Tree, with an optional visual-state discriminator."
        ),
    )
    pruned_dom_text: str = Field(
        description="Compact Accessibility Tree (ATree) representation containing observation-local element IDs.",
    )
    screenshot_path: str | None = Field(
        default=None,
        description="Local observation screenshot path, or null when unavailable.",
    )
    visual_variant: str | None = Field(
        default=None,
        description="Visual-group fingerprint for observations sharing the same URL and ATree.",
    )


class AgentAction(SECDModel):
    """A structured planner action with action-specific argument constraints."""

    thought: str = Field(
        min_length=1,
        description="Brief evidence-based rationale and the purpose of the action.",
    )
    action_type: Literal[
        "click", "input", "enter", "dismiss", "macro", "go_back", "finish"
    ] = Field(
        description=(
            "Action type: atomic actions (click, input, enter, dismiss), "
            "macro-action invocation (macro), backtracking (go_back), or finish."
        ),
    )
    target_id: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Current element ID. Required for click/input, optional for enter/dismiss, "
            "and null for macro/go_back/finish."
        ),
    )
    value: str | None = Field(
        default=None,
        description=(
            "Text for input (including an empty string to clear a field), or the "
            "macro skill_name for macro. Otherwise null."
        ),
    )
    extracted_ids: list[int] | None = Field(
        default=None,
        description=(
            "All detected credential component IDs for finish, such as account or password inputs. Otherwise null."
        ),
    )

    @model_validator(mode="after")
    def validate_action_arguments(self) -> AgentAction:
        """Validate action arguments and terminal credential selections."""
        if self.action_type in {"click", "input"}:
            if self.target_id is None:
                raise ValueError(f"{self.action_type} requires target_id")

        if self.action_type in {"macro", "go_back", "finish"}:
            if self.target_id is not None:
                raise ValueError(f"{self.action_type} does not accept target_id")

        if self.action_type == "input":
            if self.value is None:
                raise ValueError(
                    "input requires value; use an empty string to clear a field"
                )
        elif self.action_type == "macro":
            if not self.value or not self.value.strip():
                raise ValueError("macro requires a non-empty skill name in value")
        elif self.value is not None:
            raise ValueError(f"{self.action_type} does not accept value")

        if self.action_type == "finish":
            if not self.extracted_ids:
                raise ValueError("finish requires a non-empty extracted_ids list")
        elif self.extracted_ids is not None:
            raise ValueError(f"{self.action_type} does not accept extracted_ids")

        return self


class ActionFeedback(SECDModel):
    """Execution feedback that distinguishes completion from page progress."""

    previous_state_hash: str = Field(
        min_length=1,
        description="State fingerprint before executing the action.",
    )
    new_state_hash: str = Field(
        min_length=1,
        description="State fingerprint after re-observation, possibly equal to the previous fingerprint.",
    )
    success: bool = Field(
        description="Whether execution succeeded. This does not establish detection progress.",
    )
    action_dispatched: bool | None = Field(
        default=None,
        description="Whether the action was sent to the browser. Older trajectories may omit this field.",
    )
    message: str = Field(
        min_length=1,
        description="Execution feedback or an error description.",
    )


class TrajectoryStep(SECDModel):
    """A state-graph edge containing an action and its execution feedback."""

    from_state: WebState = Field(
        description="Page observation before the action.",
    )
    action: AgentAction = Field(
        description="Structured action associated with this transition.",
    )
    to_state: WebState = Field(
        description="Page observation after the action.",
    )
    feedback: ActionFeedback = Field(
        description="Execution feedback whose state hashes match the transition endpoints.",
    )

    @model_validator(mode="after")
    def validate_state_consistency(self) -> TrajectoryStep:
        """Require feedback hashes to match the transition endpoints."""
        if self.feedback.previous_state_hash != self.from_state.state_hash:
            raise ValueError(
                "feedback.previous_state_hash must match from_state.state_hash"
            )
        if self.feedback.new_state_hash != self.to_state.state_hash:
            raise ValueError("feedback.new_state_hash must match to_state.state_hash")
        return self


class MacroSkill(SECDModel):
    """A reusable action template extracted from past trajectories.

    Demonstration target IDs must be rebound to the current observation using
    the skill description and semantic roles before execution."""

    skill_name: str = Field(
        min_length=1,
        description="Macro name, such as open_login_modal or advance_identifier_stage.",
    )
    description: str = Field(
        min_length=1,
        description="Purpose, applicability, semantic targets and expected completion condition.",
    )
    action_sequence: list[AgentAction] = Field(
        min_length=1,
        description="Nonempty ordered action templates whose targets require rebinding before execution.",
    )


class MemoryPattern(SECDModel):
    """A reusable UI pattern stored and embedded by the memory module."""

    pattern_id: str = Field(
        min_length=1,
        description="Persistent pattern identifier used for retrieval, updates and deduplication.",
    )
    trigger_context: str = Field(
        min_length=1,
        description="UI semantics, layout or authentication-stage features that trigger this pattern.",
    )
    suggested_strategy: str = Field(
        min_length=1,
        description="Reusable exploration advice with semantic targets rather than site-specific element IDs.",
    )


__all__ = [
    "DOMElement",
    "WebState",
    "AgentAction",
    "ActionFeedback",
    "TrajectoryStep",
    "MacroSkill",
    "MemoryPattern",
]
