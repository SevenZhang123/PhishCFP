"""Maintain a task-local state graph with consistent observation hashes."""

from __future__ import annotations

import re

import networkx as nx

from secd.schemas import TrajectoryStep, WebState


def element_ids(state: WebState) -> set[int]:
    """Match only the line-leading element IDs emitted by perception."""
    return {
        int(x) for x in re.findall(r"^\[ID:\s*(\d+)\]\s+<", state.pruned_dom_text, re.M)
    }


def validate_success(trajectory: list[TrajectoryStep]) -> None:
    """Validate trajectory continuity, action grounding and terminal evidence."""
    if not trajectory:
        raise ValueError("A successful trajectory requires at least one finish step")
    observations: dict[str, tuple[str, str, str | None]] = {}
    for index, step in enumerate(trajectory):
        TrajectoryStep.model_validate(step.model_dump())
        for state in (step.from_state, step.to_state):
            content = (state.url, state.pruned_dom_text, state.visual_variant)
            if observations.setdefault(state.state_hash, content) != content:
                raise ValueError(
                    "The trajectory maps the same hash to different observations"
                )
        if not step.feedback.success or step.action.action_type == "go_back":
            raise ValueError(
                "Successful paths cannot contain failed actions or backtracks"
            )
        if (
            index
            and trajectory[index - 1].to_state.state_hash != step.from_state.state_hash
        ):
            raise ValueError("Trajectory is discontinuous")
        if index < len(trajectory) - 1 and step.action.action_type == "finish":
            raise ValueError("Finish must be the last trajectory step")
        if (
            step.action.target_id is not None
            and step.action.target_id not in element_ids(step.from_state)
        ):
            raise ValueError("Action target is absent from its observation")
    last = trajectory[-1]
    if last.action.action_type != "finish":
        raise ValueError("A successful finish record is missing")
    if last.from_state.state_hash != last.to_state.state_hash:
        raise ValueError("Finish must preserve the page state")
    if not set(last.action.extracted_ids or []).issubset(element_ids(last.to_state)):
        raise ValueError("Predictions contain IDs outside the current observation")


class StateGraph:
    """Store parallel transition records to preserve earlier successful actions."""

    def __init__(self) -> None:
        self.graph = nx.DiGraph()
        self.root_hash: str | None = None

    def add_state(self, state: WebState) -> None:
        state = WebState.model_validate(state.model_dump())
        if state.state_hash in self.graph:
            previous = self.graph.nodes[state.state_hash]["state"]
            if (previous.url, previous.pruned_dom_text, previous.visual_variant) != (
                state.url,
                state.pruned_dom_text,
                state.visual_variant,
            ):
                raise ValueError("The same state hash maps to different observations")
        else:
            self.graph.add_node(state.state_hash, state=state)
        if self.root_hash is None:
            self.root_hash = state.state_hash

    def add_transition(self, step: TrajectoryStep) -> None:
        step = TrajectoryStep.model_validate(step.model_dump())
        if step.action.action_type == "finish" and step.feedback.success:
            validate_success([step])
        self.add_state(step.from_state)
        self.add_state(step.to_state)
        source, target = step.from_state.state_hash, step.to_state.state_hash
        if not self.graph.has_edge(source, target):
            self.graph.add_edge(source, target, steps=[])
        # Retain failed transitions, backtracks and self-loops for diagnostics.
        self.graph[source][target]["steps"].append(step)

    def get_successful_trajectory(self, end_state_hash: str) -> list[TrajectoryStep]:
        """Find the shortest valid forward path and append its terminal finish.

        The path uses the URL/DOM abstraction. Prefer successful edges, then
        recover connectivity through dispatched actions with observed state
        progress despite executor errors. Hidden session state may affect replay."""
        if self.root_hash is None or end_state_hash not in self.graph:
            raise ValueError("The root or terminal state is missing")
        terminal = self.graph.get_edge_data(end_state_hash, end_state_hash, {}).get(
            "steps", []
        )
        finishes = [
            s
            for s in terminal
            if s.feedback.success and s.action.action_type == "finish"
        ]
        if not finishes:
            raise ValueError("The terminal state has no successful finish record")

        clean = nx.DiGraph()
        clean.add_nodes_from(self.graph.nodes)
        observed_progress = []
        for source, target, data in self.graph.edges(data=True):
            if source == target:
                continue
            for step in data["steps"]:
                if step.action.action_type in {"go_back", "finish"}:
                    continue
                if (
                    step.action.target_id is not None
                    and step.action.target_id not in element_ids(step.from_state)
                ):
                    continue
                if step.feedback.success:
                    clean.add_edge(source, target, step=step)
                    break
                if step.feedback.action_dispatched is not False and (
                    step.from_state.url != step.to_state.url
                    or step.from_state.pruned_dom_text != step.to_state.pruned_dom_text
                    or (
                        step.from_state.visual_variant is not None
                        and step.to_state.visual_variant is not None
                        and step.from_state.visual_variant
                        != step.to_state.visual_variant
                    )
                ):
                    observed_progress.append((source, target, step))
        try:
            nodes = nx.shortest_path(clean, self.root_hash, end_state_hash)
        except nx.NetworkXNoPath:
            for source, target, step in observed_progress:
                if clean.has_edge(source, target):
                    continue
                feedback = step.feedback.model_copy(
                    update={
                        "success": True,
                        "message": f"Observed state progress despite executor feedback: {step.feedback.message}",
                    }
                )
                clean.add_edge(
                    source, target, step=step.model_copy(update={"feedback": feedback})
                )
            try:
                nodes = nx.shortest_path(clean, self.root_hash, end_state_hash)
            except nx.NetworkXNoPath as exc:
                raise ValueError(
                    "No successful or observably progressing forward path exists"
                ) from exc
        result = [clean[a][b]["step"] for a, b in zip(nodes, nodes[1:])]
        result.append(finishes[-1])
        validate_success(result)
        return [step.model_copy(deep=True) for step in result]
