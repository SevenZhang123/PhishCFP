"""Mine semantic action templates and publish independently supported macros.

The JSON store assumes one writer per library. Atomic replacement protects
files from partial writes. Independent processes require external locking."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
import hashlib
from html.parser import HTMLParser
import json
import os
import re
import tempfile
import threading
from typing import Any

from secd.action_state.graph import validate_success
from secd.evolution.memory import load_config, project_path
from secd.schemas import AgentAction, MacroSkill, TrajectoryStep, WebState


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()


def _semantic_sequence(steps):
    return [(kind, target.rsplit("/", 1)[-1]) for kind, target in steps]


class _ElementParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tag = ""
        self.attrs: dict[str, str] = {}
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if not self.tag:
            self.tag = tag
            self.attrs = {key: value or "" for key, value in attrs}

    def handle_data(self, data: str) -> None:
        self.text.append(data)


def ui_elements(state: WebState) -> dict[int, str]:
    """Normalize controls with an allowlisted English and Chinese authentication vocabulary.

    Domain names, accounts, free text and input values are omitted.
    Unrecognized controls retain the unknown semantic role."""
    result: dict[int, str] = {}
    for line in state.pruned_dom_text.splitlines():
        match = re.match(r"^\[ID:\s*(\d+)\]\s+(<.*)$", line)
        if not match:
            continue
        parser = _ElementParser()
        parser.feed(match[2])
        attrs = parser.attrs
        tag = (
            parser.tag
            if parser.tag in {"input", "button", "a", "select", "textarea"}
            else "element"
        )
        raw_kind = attrs.get("type", "text" if tag == "input" else "").lower()
        kind = (
            raw_kind
            if raw_kind
            in {
                "text",
                "email",
                "password",
                "tel",
                "number",
                "checkbox",
                "submit",
                "button",
            }
            else ""
        )
        autocomplete = attrs.get("autocomplete", "").lower().split()
        label = (
            " ".join(
                [
                    *parser.text,
                    *(
                        attrs.get(k, "")
                        for k in (
                            "aria-label",
                            "placeholder",
                            "name",
                            "autocomplete",
                            "title",
                        )
                    ),
                ]
            )
            .lower()
            .replace("_", " ")
        )
        semantic = "unknown"
        if tag in {"input", "textarea"} and raw_kind in {
            "text",
            "email",
            "password",
            "tel",
            "number",
            "",
        }:
            if kind == "password" or {"current-password", "new-password"}.intersection(
                autocomplete
            ):
                semantic = "password"
            elif "one-time-code" in autocomplete:
                semantic = "verification-code"
            elif (
                kind in {"email", "tel"}
                or "username" in autocomplete
                or re.search(
                    r"\b(?:e[\s-]?mail|user(?:[\s-]?name)?|identifier|login|account|phone|mobile|tel)\b|邮箱|账号|用户名|手机",
                    label,
                )
            ):
                semantic = "identifier"
        elif tag != "input" or raw_kind in {"submit", "button"}:
            for name, terms in (
                (
                    "agreement",
                    r"\b(?:accept|agree|allow|close|dismiss|cookie|consent|terms)\b|同意|接受|关闭",
                ),
                ("login", r"\b(?:log[\s-]*in|sign[\s-]*in)\b|登录|登入"),
                ("continue", r"\b(?:next|submit|continue|proceed)\b|下一步|继续"),
                ("account", r"\b(account|profile|avatar)\b"),
                ("menu", r"\bmenu\b"),
                ("verify", r"\b(verify|confirm)\b"),
            ):
                if re.search(terms, label):
                    semantic = name
                    break
            if semantic == "unknown" and kind == "submit":
                semantic = "submit"
        result[int(match[1])] = f"{tag}/{kind}/{semantic}"
    return result


def abstract_step(step: TrajectoryStep) -> dict[str, Any]:
    """Create a site-independent representation for skill mining and reflection."""
    before, after = ui_elements(step.from_state), ui_elements(step.to_state)
    action = step.action
    # Exclude rationale, feedback text, URLs, screenshot paths and literal input values.
    value = (
        "{identifier}"
        if action.action_type == "input" and action.value
        else action.value
    )
    return {
        "before_controls": sorted(before.values()),
        "action_type": action.action_type,
        "target": before.get(action.target_id, "viewport"),
        "value": value,
        "after_controls": sorted(after.values()),
        "found_controls": [after[x] for x in action.extracted_ids or [] if x in after],
    }


class SkillLibrary:
    def __init__(self, config: Mapping[str, Any] | None = None) -> None:
        settings = load_config(config)["evolution"]
        self.enabled = settings["enabled"]
        self.validate_before_publish = settings["validate_before_publish"]
        self.min_support = int(settings["min_skill_support"])
        self.max_length = int(settings["max_macro_length"])
        if self.min_support < 1 or self.max_length < 2:
            raise ValueError(
                "min_skill_support must be at least 1 and max_macro_length at least 2"
            )
        self.path = project_path(settings["skill_library_path"]) / "skills.json"
        self._lock = threading.RLock()
        self._data: dict[str, Any] = {"version": 1, "seen_tasks": [], "candidates": {}}
        if self.path.exists():
            self._data = json.loads(self.path.read_text(encoding="utf-8"))
            if self._data.get("version") != 1:
                raise ValueError("Unsupported skill-library format version")
            candidates = {}
            for old_key, record in self._data["candidates"].items():
                skill = MacroSkill.model_validate(record["skill"])
                if not isinstance(record["support"], list) or not all(
                    isinstance(x, str) for x in record["support"]
                ):
                    raise ValueError("Corrupt skill-support records")
                targets = [
                    re.match(r"^Target semantic: ([^;]+);", a.thought)
                    for a in skill.action_sequence
                ]
                key = (
                    digest(
                        _semantic_sequence(
                            (a.action_type, target[1])
                            for a, target in zip(skill.action_sequence, targets)
                        )
                    )
                    if all(targets)
                    else old_key
                )
                if key in candidates:
                    support = candidates[key]["support"] + record["support"]
                    candidates[key]["support"] = list(dict.fromkeys(support))
                else:
                    candidates[key] = record
            self._data["candidates"] = candidates
            for record in self._data.get("seed_skills", {}).values():
                MacroSkill.model_validate(record["skill"])

    def _persist(self, data: dict[str, Any]) -> None:
        """Flush a temporary file and atomically replace the library after a complete write."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.path.parent, delete=False
            ) as file:
                temporary = file.name
                json.dump(data, file, ensure_ascii=False, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self.path)
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)

    def learn_from_trajectory(
        self,
        trajectory: list[TrajectoryStep],
        *,
        task_id: str | None = None,
        memory_pattern_id: str | None = None,
        preferred: bool = False,
    ) -> list[MacroSkill]:
        """Mine consecutive action sequences of length 2..max_macro_length.

        Count each task_id once and return newly published macros. Without an
        explicit task ID, deduplicate by trajectory contents. Independent tasks
        following the same path require distinct task IDs."""
        if not self.enabled:
            return []
        validate_success(trajectory)
        key = digest(
            task_id
            if task_id is not None
            else [
                (s.from_state.state_hash, s.to_state.state_hash, s.action.model_dump())
                for s in trajectory
            ]
        )
        with self._lock:
            if key in self._data["seen_tasks"]:
                return []
            data = deepcopy(self._data)
            data["seen_tasks"].append(key)
            steps = trajectory[
                :-1
            ]  # Finish supplies terminal evidence and is excluded from macro action sequences.
            signatures = [abstract_step(s) for s in steps]
            observed: set[str] = set()
            published: list[MacroSkill] = []
            for length in range(2, min(self.max_length, len(steps)) + 1):
                for start in range(len(steps) - length + 1):
                    window = signatures[start : start + length]
                    # Mine only flat atomic action windows with known semantic targets.
                    if any(
                        w["action_type"] in {"macro", "go_back", "finish"}
                        or (
                            w["target"].endswith("/unknown")
                            and w["action_type"] not in {"enter", "dismiss"}
                        )
                        or (
                            w["action_type"] == "input"
                            and not w["target"].endswith("/identifier")
                        )
                        for w in window
                    ):
                        continue
                    sequence = _semantic_sequence(
                        (w["action_type"], w["target"]) for w in window
                    )
                    candidate_id = digest(sequence)
                    if candidate_id in observed:
                        continue
                    observed.add(candidate_id)
                    record = data["candidates"].get(candidate_id)
                    if record is None:
                        actions = [
                            AgentAction(
                                thought=f"Target semantic: {w['target']}; rebind to the current observation.",
                                action_type=s.action.action_type,
                                target_id=s.action.target_id,
                                value=w["value"],
                            )
                            for s, w in zip(steps[start : start + length], window)
                        ]
                        skill = MacroSkill(
                            skill_name=f"macro_{candidate_id[:16]}",
                            description=(
                                "Rebind all demonstration IDs and {identifier} before use; observe after each step. "
                                + json.dumps(sequence, ensure_ascii=False)
                            ),
                            action_sequence=actions,
                        )
                        record = {"skill": skill.model_dump(mode="json"), "support": []}
                        data["candidates"][candidate_id] = record
                    previous_support = len(set(record["support"]))
                    record["support"].append(key)
                    if memory_pattern_id:
                        pattern_ids = record.setdefault("memory_pattern_ids", [])
                        if memory_pattern_id not in pattern_ids:
                            pattern_ids.append(memory_pattern_id)
                    if preferred:
                        record.setdefault("preferred_support", []).append(key)
                    if (
                        previous_support
                        < self.min_support
                        <= len(set(record["support"]))
                    ):
                        skill = MacroSkill.model_validate(record["skill"])
                        if self.validate_before_publish:
                            # Validate source evidence and template structure before publishing a macro.
                            if any(
                                a.action_type in {"finish", "go_back", "macro"}
                                for a in skill.action_sequence
                            ):
                                raise ValueError(
                                    "Macros cannot contain finish, go_back, or nested macro actions"
                                )
                        published.append(skill)
            self._persist(data)
            self._data = data
            return published

    def save_skill(self, skill: MacroSkill) -> None:
        """Import or update a named seed skill without fabricating support counts.

        Seed skills are explicitly supplied by the caller. Automatic promotion
        continues to use the support threshold in learn_from_trajectory()."""
        skill = MacroSkill.model_validate(skill.model_dump())
        if len(skill.action_sequence) > self.max_length:
            raise ValueError("Seed skill exceeds max_macro_length")
        if any(
            action.action_type in {"finish", "go_back", "macro"}
            for action in skill.action_sequence
        ):
            raise ValueError(
                "Seed skills cannot contain finish, go_back, or nested macro actions"
            )
        with self._lock:
            if any(
                record["skill"]["skill_name"] == skill.skill_name
                for record in self._data["candidates"].values()
            ):
                raise ValueError("Seed skill names cannot overwrite learned candidates")
            data = deepcopy(self._data)
            data.setdefault("seed_skills", {})[skill.skill_name] = {
                "source": "manual_seed",
                "skill": skill.model_dump(mode="json"),
            }
            self._persist(data)
            self._data = data

    def get_all_skills(self) -> list[MacroSkill]:
        """Return supported learned macros and explicitly imported seed skills."""
        with self._lock:
            learned = [
                MacroSkill.model_validate(record["skill"])
                for _, record in sorted(self._data["candidates"].items())
                if len(set(record["support"])) >= self.min_support
            ]
            seeds = [
                MacroSkill.model_validate(record["skill"])
                for _, record in sorted(self._data.get("seed_skills", {}).items())
            ]
            return learned + seeds

    def select_for_state(
        self,
        state: WebState,
        memory_ids: set[str],
        *,
        require_entry_structure: bool = False,
    ) -> list[MacroSkill]:
        """Expose the strongest linked macro or a preferred two-step flow."""
        by_id = {
            key: tuple(value.split("/", 2)) for key, value in ui_elements(state).items()
        }
        controls = list(by_id.values())
        credential_roles = {
            role
            for tag, _, role in controls
            if tag in {"input", "textarea"}
            and role in {"identifier", "password", "verification-code"}
        }
        if {"identifier", "password"} <= credential_roles:
            return []
        collapsed_roles = set()
        if require_entry_structure:
            for line in state.pruned_dom_text.splitlines():
                match = re.match(
                    r'^\[ID:\s*(\d+)\]\s+<[^>]*\baria-expanded="false"', line
                )
                if match and int(match[1]) in by_id:
                    collapsed_roles.add(by_id[int(match[1])][-1])
        matches = []
        with self._lock:
            for record in self._data["candidates"].values():
                support = len(set(record["support"]))
                if support < self.min_support:
                    continue
                skill = MacroSkill.model_validate(record["skill"])
                first = skill.action_sequence[0]
                target = re.match(r"^Target semantic: ([^;]+);", first.thought)
                role = target[1].rsplit("/", 1)[-1] if target else None
                if first.action_type == "input":
                    dom_match = role == "identifier" and credential_roles == {
                        "identifier"
                    }
                elif first.action_type in {"enter", "dismiss"} and role in {
                    None,
                    "viewport",
                }:
                    dom_match = True
                else:
                    dom_match = role not in {None, "unknown", "viewport"} and any(
                        observed_role == role for _, _, observed_role in controls
                    )
                memory_match = bool(
                    memory_ids.intersection(record.get("memory_pattern_ids", ()))
                )
                priority = len(set(record.get("preferred_support", ())))
                preferred_match = (
                    priority > 0 and len(skill.action_sequence) == 2 and dom_match
                )
                if require_entry_structure:
                    if len(skill.action_sequence) != 2 or not dom_match:
                        continue
                    second = skill.action_sequence[1]
                    second_target = re.match(
                        r"^Target semantic: ([^;]+);", second.thought
                    )
                    next_role = (
                        second_target[1].rsplit("/", 1)[-1] if second_target else None
                    )
                    onward = {"continue", "verify", "submit", "login"}
                    identifier_flow = first.action_type == "input" and (
                        second.action_type == "enter"
                        or (
                            second.action_type == "click"
                            and next_role in onward
                            and any(
                                observed_role == next_role
                                for _, _, observed_role in controls
                            )
                        )
                    )
                    menu_flow = (
                        first.action_type in {"click", "dismiss"}
                        and second.action_type == "click"
                        and next_role in onward
                        and (
                            role in {"menu", "account", "agreement"}
                            or role in collapsed_roles
                        )
                    )
                    if not (identifier_flow or menu_flow):
                        continue
                if memory_match or preferred_match:
                    matches.append(
                        (
                            (
                                -int(memory_match),
                                -int(dom_match),
                                -priority,
                                -support,
                                len(skill.action_sequence),
                                skill.skill_name,
                            ),
                            skill,
                        )
                    )
        return [skill for _, skill in sorted(matches, key=lambda match: match[0])[:1]]
