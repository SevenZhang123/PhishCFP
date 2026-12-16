"""SECD perception, planning, backtracking and gated online evolution."""

from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from copy import deepcopy
import json
from pathlib import Path
import time
from uuid import uuid4

from secd.action_state.graph import StateGraph
from secd.agent.critic import Critic
from secd.agent.llm import LLMClient, track_step
from secd.agent.planner import Planner, PlanningOutputExhausted
from secd.agent.prompts.templates import DOM_TRANSLATION_PROMPT
from secd.evolution.memory import MemoryBank, load_config, project_path
from secd.evolution.reflection import EvolutionEngine, learning_quality
from secd.evolution.skills import SkillLibrary, ui_elements
from secd.result import DetectionResult
from secd.runtime import (
    GUIDANCE,
    Observer,
    execute,
    execute_macro,
    latest_page,
    progress,
    record_dispatch,
    resolve_ids,
)
from secd.schemas import ActionFeedback, AgentAction, MemoryPattern, TrajectoryStep
from secd.storage import append_jsonl, atomic_json


class SECDDetector:
    """Explore one page and persist reusable experience after detection.

    Use a new detector and work directory for each task. Memory and skills
    persist at the configured shared paths. Keep one writer per shared bank.
    An injected LLM client remains owned by the caller.
    """

    def __init__(
        self,
        work_dir: str | Path,
        config: dict | None = None,
        *,
        llm: LLMClient | None = None,
        memory: MemoryBank | None = None,
        skills: SkillLibrary | None = None,
    ):
        self.settings = deepcopy(load_config(config))
        self.work = project_path(work_dir)
        self.work.mkdir(parents=True, exist_ok=True)
        if any(self.work.iterdir()):
            raise ValueError("Use an empty work directory for each detection task")
        self.steps_taken = 0
        evolution = self.settings["evolution"]
        self.config = {
            "max_steps": self.settings["agent"]["max_steps_per_task"],
            "selective_gating": evolution.get("selective_gating", True),
            "require_entry_structure": evolution.get("require_entry_structure", True),
            "initial_only_references": evolution.get("initial_only_references", False),
        }
        if type(self.config["max_steps"]) is not int or self.config["max_steps"] < 1:
            raise ValueError("max_steps_per_task must be a positive integer")
        if evolution.get("enabled", True):
            self.memory = memory if memory is not None else MemoryBank(self.settings)
            self.skills = skills if skills is not None else SkillLibrary(self.settings)
        else:
            self.memory = memory
            self.skills = skills
        self._owns_llm = llm is None
        self.llm = llm if llm is not None else LLMClient(**self.settings["llm"])
        self.planner = Planner(self.llm)
        self.critic = Critic(self.llm)
        self.engine = EvolutionEngine(self.settings, llm=self.llm, multimodal=True)
        self.observer = Observer(self.work, track_visual_progress=True)

    async def prepare(self, page):
        """Install perception hooks before navigating the supplied page."""
        await self.observer.prepare(page)

    async def _validate_learning_inputs(self, page, identifiers):
        """Require editable final controls before admitting a trajectory for learning."""
        try:
            editable = await asyncio.wait_for(
                asyncio.gather(
                    *[
                        page.locator(f'[data-agent-id="{identifier}"]').is_editable(
                            timeout=2500
                        )
                        for identifier in identifiers
                    ]
                ),
                timeout=4,
            )
            return bool(editable and all(editable))
        except Exception:
            return False

    def planning_skills(self, state, memories):
        if self.config.get("selective_gating"):
            return self.skills.select_for_state(
                state,
                {memory.pattern_id for memory in memories},
                require_entry_structure=self.config.get(
                    "require_entry_structure",
                    self.config.get("initial_only_references", False),
                ),
            )
        return self.skills.get_all_skills()

    @staticmethod
    def follows_entry_transition(step):
        """Use the role as it was observed immediately before the dispatched action."""
        if not step.feedback.success or step.feedback.action_dispatched is not True:
            return False
        control = ui_elements(step.from_state).get(step.action.target_id, "")
        return (step.action.action_type, control.rsplit("/", 1)[-1]) in {
            ("click", "agreement"),
            ("dismiss", "agreement"),
            ("input", "identifier"),
        }

    async def detect(self, page, url):
        self.finish_locked_at = None
        planning_attempt_id = uuid4().hex
        trajectory = []
        feedback = None
        critique = None
        initial_query = None
        explored_from_scratch = True
        state = await self.observer.observe(page, url)
        visits = Counter({state.state_hash: 1})
        no_progress = 0
        backtracks = 0
        consecutive_planning_errors = 0
        blocked_targets = defaultdict(set)
        backtracked_states = set()
        just_backtracked = False
        max_steps = self.config["max_steps"]
        planning_limit = 2 * max_steps
        for turn in range(planning_limit + 1):
            memories, skills = [], []
            finish_only = self.steps_taken >= max_steps or turn == planning_limit
            early_state = turn == 0 or (
                not self.config.get("initial_only_references")
                and turn == 1
                and trajectory
                and self.follows_entry_transition(trajectory[-1])
            )
            if (
                self.settings["evolution"]["enabled"]
                and early_state
                and not (finish_only or no_progress or critique or backtracks)
            ):
                with track_step(f"{planning_attempt_id}:{turn}"):
                    query = await self.llm.ask_dom_translator(
                        DOM_TRANSLATION_PROMPT,
                        state.pruned_dom_text,
                        screenshot_path=state.screenshot_path,
                    )
                memories = await asyncio.to_thread(
                    self.memory.retrieve, query, self.settings["evolution"]["rag_top_k"]
                )
                skills = await asyncio.to_thread(self.planning_skills, state, memories)
                if turn == 0:
                    initial_query = query
                    explored_from_scratch = not bool(memories)
            skill_map = {skill.skill_name: skill for skill in skills}
            node = (state.url, state.pruned_dom_text)
            blocked = blocked_targets[node] if node in backtracked_states else set()
            try:
                with track_step(f"{planning_attempt_id}:{turn}"):
                    action = await self.planner.plan(
                        state,
                        memories,
                        skills,
                        feedback,
                        GUIDANCE + "\n" + (critique or ""),
                        blocked_target_ids=blocked,
                        forbid_backtrack=just_backtracked,
                        finish_only=finish_only,
                    )
            except PlanningOutputExhausted:
                consecutive_planning_errors += 1
                if finish_only or consecutive_planning_errors >= 2:
                    break
                critique = "Previous output could not be validated. Choose an action using current observation IDs."
                continue
            consecutive_planning_errors = 0
            before = state
            if action.action_type == "finish":
                predicted = await resolve_ids(page, action.extracted_ids)
                self.finish_locked_at = time.perf_counter()
                feedback = ActionFeedback(
                    previous_state_hash=state.state_hash,
                    new_state_hash=state.state_hash,
                    success=True,
                    message="Agent declared credential component localization",
                )
                step = TrajectoryStep(
                    from_state=state, to_state=state, action=action, feedback=feedback
                )
                atomic_json(
                    self.work / "finish_prediction.json",
                    {
                        "extracted_ids": action.extracted_ids,
                        "predicted_elements": predicted,
                        "steps_taken": self.steps_taken,
                        "state": state.model_dump(mode="json"),
                        "finish_locked_perf_counter": self.finish_locked_at,
                        "initial_query": initial_query,
                        "explored_from_scratch": explored_from_scratch,
                        "trajectory": [
                            s.model_dump(mode="json") for s in [*trajectory, step]
                        ],
                    },
                )
                trajectory.append(step)
                append_jsonl(
                    self.work / "trajectory.jsonl", step.model_dump(mode="json")
                )
                return DetectionResult(
                    predicted,
                    self.steps_taken,
                    page,
                    [s.model_dump(mode="json") for s in trajectory],
                    {
                        "variant": "SECD full online evolution",
                        "learning_signal": "grounded agent finish",
                        "finished_by_agent": True,
                        "extracted_ids": action.extracted_ids,
                        "initial_query": initial_query,
                        "explored_from_scratch": explored_from_scratch,
                        "learning_evidence_complete": await self._validate_learning_inputs(
                            page, action.extracted_ids
                        ),
                        "extracted_dom_elements": [
                            line
                            for line in state.pruned_dom_text.splitlines()
                            if any(
                                __import__("re").match(
                                    r"^\[ID:\s*" + str(i) + r"\]\s+<", line
                                )
                                for i in action.extracted_ids
                            )
                        ],
                        "backtrack_attempts": backtracks,
                        "interaction_budget": max_steps,
                    },
                )
            if finish_only:
                break
            if (
                not just_backtracked
                and no_progress >= self.settings["agent"]["max_consecutive_no_progress"]
            ):
                action = AgentAction(
                    thought="Backtrack after ineffective transitions.",
                    action_type="go_back",
                )
            if action.action_type == "go_back":
                if (
                    just_backtracked
                    or backtracks >= self.settings["agent"]["backtrack_limit"]
                ):
                    break
                backtracks += 1
                no_progress = 0

            def count_dispatch():
                record_dispatch(self)
                progress(self)

            if action.action_type == "macro":
                selected_skill = skill_map.get(action.value or "")
                if selected_skill is None:
                    ok, message, dispatched = (
                        False,
                        f"Requested macro '{action.value}' is unavailable in the current state",
                        False,
                    )
                else:
                    ok, message, dispatched, page = await execute_macro(
                        page,
                        selected_skill,
                        self.observer,
                        url,
                        state=before,
                        on_dispatch=count_dispatch,
                    )
            else:
                ok, message, dispatched = await execute(
                    page, action, on_dispatch=count_dispatch
                )
            progress(self)
            page = latest_page(page)
            state = await self.observer.observe(page, url)
            feedback = ActionFeedback(
                previous_state_hash=before.state_hash,
                new_state_hash=state.state_hash,
                success=ok,
                message=message,
                action_dispatched=dispatched,
            )
            step = TrajectoryStep(
                from_state=before, to_state=state, action=action, feedback=feedback
            )
            if action.action_type == "go_back":
                returned = (state.url, state.pruned_dom_text)
                abandoned = next(
                    (
                        edge
                        for edge in reversed(trajectory)
                        if edge.feedback.action_dispatched is True
                        and edge.action.target_id is not None
                        and (edge.from_state.url, edge.from_state.pruned_dom_text)
                        == returned
                        and edge.from_state.state_hash != edge.to_state.state_hash
                    ),
                    None,
                )
                if abandoned is not None:
                    blocked_targets[returned].add(abandoned.action.target_id)
                backtracked_states.add(returned)
            trajectory.append(step)
            append_jsonl(self.work / "trajectory.jsonl", step.model_dump(mode="json"))
            visits[state.state_hash] += 1
            if action.action_type == "go_back":
                # Revisiting an older node is the intended result of a retreat.
                no_progress = 0
                just_backtracked = True
                critique = "Backtrack completed. Choose a different current target or finish from the visible evidence."
                continue
            just_backtracked = False
            ineffective = (
                not dispatched
                or before.state_hash == state.state_hash
                or visits[state.state_hash] > 1
            )
            no_progress = no_progress + 1 if ineffective else 0
            critique = None
            if ineffective:
                if action.target_id is not None:
                    blocked_targets[node].add(action.target_id)
                critique = await self.critic.diagnose(trajectory, state)
        return DetectionResult(
            [],
            self.steps_taken,
            page,
            metadata={
                "backtrack_attempts": backtracks,
                "interaction_budget": max_steps,
            },
        )

    async def evolve(self, result, task_id):
        if (
            not self.settings["evolution"]["enabled"]
            or not result.predicted_elements
            or not result.trajectory
        ):
            return {"evolution_triggered": False}
        status = {
            "evolution_triggered": True,
            "memory_saved": False,
            "skill_learning_completed": False,
        }
        try:
            graph = StateGraph()
            observed = [
                TrajectoryStep.model_validate(event) for event in result.trajectory
            ]
            for step in observed:
                graph.add_transition(step)
            clean = graph.get_successful_trajectory(step.to_state.state_hash)
        except Exception as exc:
            return dict(status, evolution_error=f"learning_path:{type(exc).__name__}")

        selective = self.config.get("selective_gating", False)
        if selective:
            quality = learning_quality(
                clean,
                observed,
                result.steps_taken,
                len(result.predicted_elements),
                result.metadata.get("learning_evidence_complete", False),
            )
            status["learning_quality"] = quality
            if not quality["admitted"]:
                return dict(status, evolution_triggered=False)

        errors = []
        reflection = self.work / "reflection.json"
        pattern = None
        explored_from_scratch = result.metadata.get("explored_from_scratch", True)
        initial_query = result.metadata.get("initial_query")
        if explored_from_scratch:
            # Archive newly discovered page structures encountered through from-scratch exploration.
            try:
                if not reflection.exists():
                    pattern = await self.engine.evolve(
                        clean, initial_query=initial_query
                    )
                    atomic_json(
                        reflection,
                        {"pattern": pattern.model_dump(mode="json") if pattern else None},
                    )
                else:
                    data = json.loads(reflection.read_text(encoding="utf-8"))
                    if data["pattern"]:
                        pattern = MemoryPattern.model_validate(data["pattern"])
                if pattern is None:
                    errors.append("No valid reflection produced")
            except Exception as exc:
                pattern = None
                errors.append(f"reflection:{type(exc).__name__}")
            if pattern is not None:
                try:
                    await asyncio.to_thread(
                        self.memory.save_pattern, pattern, key_text=initial_query
                    )
                    status["memory_saved"] = True
                except Exception as exc:
                    errors.append(f"memory:{type(exc).__name__}")
        try:
            if selective:
                await asyncio.to_thread(
                    self.skills.learn_from_trajectory,
                    clean,
                    task_id=task_id,
                    memory_pattern_id=(
                        pattern.pattern_id if status["memory_saved"] else None
                    ),
                    preferred=quality["preferred"],
                )
            else:
                await asyncio.to_thread(
                    self.skills.learn_from_trajectory, clean, task_id=task_id
                )
            status["skill_learning_completed"] = True
        except Exception as exc:
            errors.append(f"skills:{type(exc).__name__}")
        return dict(status, evolution_error="; ".join(errors) or None)

    async def close(self):
        """Close the internally created LLM client."""
        if self._owns_llm:
            await self.llm.aclose()
