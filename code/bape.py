#!/usr/bin/env python3
"""BAPE-based credential input component detection.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from playwright.async_api import BrowserContext, Frame, Page


ActionKind = Literal["click", "input", "scroll", "dismiss"]


@dataclass(slots=True)
class CredentialField:
    """A visible credential component located by BAPE."""

    selector: str
    frame_url: str
    frame_index: int
    kind: str
    role: str
    accessible_name: str
    input_type: str
    autocomplete: str
    input_mode: str
    pattern: str
    min_length: int
    max_length: int
    required: bool
    form_id: str

    @classmethod
    def from_mapping(cls, value: dict[str, Any], frame: Frame, frame_index: int) -> "CredentialField":
        return cls(
            selector=f'[data-phishcfp-id="{value["marker"]}"]',
            frame_url=frame.url,
            frame_index=frame_index,
            kind=str(value.get("kind") or "credential"),
            role=str(value.get("role") or "textbox"),
            accessible_name=str(value.get("name") or ""),
            input_type=str(value.get("type") or "text"),
            autocomplete=str(value.get("autocomplete") or ""),
            input_mode=str(value.get("inputMode") or ""),
            pattern=str(value.get("pattern") or ""),
            min_length=int(value.get("minLength") or 0),
            max_length=int(value.get("maxLength") or 0),
            required=bool(value.get("required")),
            form_id=str(value.get("formId") or ""),
        )


@dataclass(slots=True)
class BAPEAction:
    step: int
    kind: ActionKind
    selector: str | None
    frame_url: str
    accessible_name: str
    rationale: str
    state_digest: str
    succeeded: bool = False
    error: str | None = None


@dataclass(slots=True)
class BAPEResult:
    reached_target: bool
    fields: list[CredentialField] = field(default_factory=list)
    actions: list[BAPEAction] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    stop_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "reached_target": self.reached_target,
            "fields": [asdict(item) for item in self.fields],
            "actions": [asdict(item) for item in self.actions],
            "observations": self.observations,
            "stop_reason": self.stop_reason,
        }


# The policy is intentionally JavaScript. It uses AXTree role/name pairs as 
# the semantic observation and DOM only as the actuator bridge needed to attach 
# stable selectors to actionable accessibility nodes.
PLANNER_JS = r"""
({axNodes, history, frameIndex, phase}) => {
  const norm = (s) => String(s || '').toLowerCase().replace(/\s+/g, ' ').trim();
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.display !== 'none' &&
      style.visibility !== 'hidden' && style.opacity !== '0' && !el.disabled;
  };
  const accessibleName = (el) => {
    const labelled = norm(el.getAttribute('aria-labelledby'));
    let pieces = [];
    if (labelled) {
      pieces.push(...labelled.split(/\s+/).map(id => document.getElementById(id)?.innerText || ''));
    }
    if (el.labels) pieces.push(...Array.from(el.labels).map(label => label.innerText || ''));
    pieces.push(el.getAttribute('aria-label'), el.innerText, el.value, el.placeholder,
      el.name, el.id, el.getAttribute('autocomplete'));
    return norm(pieces.filter(Boolean).join(' ')).slice(0, 180);
  };
  const roleOf = (el) => {
    const explicit = norm(el.getAttribute('role'));
    if (explicit) return explicit;
    if (el.matches('button,input[type=submit],input[type=button]')) return 'button';
    if (el.matches('a[href]')) return 'link';
    if (el.matches('textarea')) return 'textbox';
    if (el.matches('select')) return 'combobox';
    if (el.matches('input[type=checkbox]')) return 'checkbox';
    if (el.matches('input[type=radio]')) return 'radio';
    if (el.matches('input')) return 'textbox';
    return el.tagName.toLowerCase();
  };
  const classifyCredential = (el, name) => {
    const type = norm(el.type);
    const ac = norm(el.getAttribute('autocomplete'));
    const semantic = `${name} ${type} ${ac}`;
    if (type === 'password' || /current-password|new-password/.test(ac)) return 'password';
    if (/one-time-code/.test(ac) || /\botp\b|one.?time|verification code|security code|验证码/.test(semantic)) return 'otp';
    if (/cc-number/.test(ac) || /card number|credit card|银行卡|卡号/.test(semantic)) return 'card';
    if (/seed phrase|mnemonic|recovery phrase|助记词/.test(semantic)) return 'seed';
    if (type === 'email' || /email/.test(ac) || /e-?mail|邮箱/.test(semantic)) return 'email';
    if (type === 'tel' || /tel|phone/.test(ac) || /phone|mobile|手机|手机号/.test(semantic)) return 'phone';
    if (/username/.test(ac) || /user.?name|login id|account id|账号|用户名/.test(semantic)) return 'username';
    return null;
  };
  const markerFor = (el) => {
    if (!el.dataset.phishcfpId) {
      window.__phishcfpSequence = (window.__phishcfpSequence || 0) + 1;
      el.dataset.phishcfpId = `pcfp-${frameIndex}-${window.__phishcfpSequence}`;
    }
    return el.dataset.phishcfpId;
  };
  let formSequence = 0;
  for (const form of document.querySelectorAll('form')) {
    if (!form.dataset.phishcfpForm) form.dataset.phishcfpForm = `form-${frameIndex}-${++formSequence}`;
  }
  const axSet = new Set((axNodes || []).map(n => `${norm(n.role)}|${norm(n.name)}`));
  const representedInAX = (role, name) => {
    if (!axSet.size) return true;
    const key = `${norm(role)}|${norm(name)}`;
    if (axSet.has(key)) return true;
    return Array.from(axSet).some(item => {
      const [axRole, axName] = item.split('|', 2);
      return axRole === norm(role) && axName && (norm(name).includes(axName) || axName.includes(norm(name)));
    });
  };
  const allInputs = Array.from(document.querySelectorAll('input:not([type=hidden]), textarea'))
    .filter(visible);
  const fields = allInputs.map(el => {
    const name = accessibleName(el);
    const kind = classifyCredential(el, name);
    if (!kind || !representedInAX(roleOf(el), name)) return null;
    return {
      marker: markerFor(el), kind, role: roleOf(el), name, type: norm(el.type) || 'text',
      autocomplete: norm(el.getAttribute('autocomplete')), inputMode: norm(el.inputMode),
      pattern: el.getAttribute('pattern') || '', minLength: Math.max(0, el.minLength || 0),
      maxLength: Math.max(0, el.maxLength || 0), required: !!el.required,
      formId: el.closest('form')?.dataset.phishcfpForm || ''
    };
  }).filter(Boolean);
  const metadata = (() => {
    const og = document.querySelector('meta[property="og:site_name"],meta[name="og:site_name"]');
    const icon = document.querySelector('link[rel~="icon"],link[rel="shortcut icon"]');
    return {title: document.title || '', ogSiteName: og?.content || '', faviconUrl: icon?.href || ''};
  })();
  if (phase === 'observe') return {fields, metadata};

  const used = new Set((history || []).map(item => `${item.kind}|${item.frame_url}|${item.accessible_name}`));
  const candidates = [];
  const add = (kind, el, score, rationale, value='') => {
    if (!visible(el)) return;
    const role = roleOf(el), name = accessibleName(el);
    if (!representedInAX(role, name)) return;
    if (used.has(`${kind}|${location.href}|${name}`)) return;
    candidates.push({kind, marker: markerFor(el), name, score, rationale, value});
  };
  const controls = Array.from(document.querySelectorAll(
    'button,input[type=submit],input[type=button],[role=button],a[href]'));
  for (const el of controls) {
    const name = accessibleName(el);
    if (/accept( all)?|agree|allow all|got it|i understand|close|dismiss|关闭|同意|接受|知道了/.test(name) &&
        !/sign.?in|log.?in|submit|登录/.test(name)) {
      add('dismiss', el, 100, 'remove a visible modal, consent wall, or overlay');
    } else if (/sign.?in|log.?in|continue|next|verify|account|portal|member|submit|登录|登入|下一步|继续|验证|提交/.test(name)) {
      add('click', el, /sign.?in|log.?in|登录|登入/.test(name) ? 90 : 80,
        'advance toward a credential-entry state');
    }
  }
  for (const el of allInputs) {
    const name = accessibleName(el);
    if (classifyCredential(el, name)) continue;
    if (el.required && !el.value && /text|search|number|tel|email/.test(norm(el.type) || 'text')) {
      add('input', el, 45, 'satisfy a required intermediate field',
        norm(el.type) === 'number' ? '1' : 'continue');
    }
  }
  if (window.scrollY + window.innerHeight < document.documentElement.scrollHeight - 4) {
    candidates.push({kind:'scroll', marker:null, name:'scroll down', score:20,
      rationale:'reveal lazily rendered or below-the-fold controls', value:''});
  }
  candidates.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  return {fields, metadata, action: candidates[0] || null};
}
"""


class BAPEDetector:
    """Bounded Active Provenance Elicitation using an AXTree observation."""

    def __init__(self, action_budget: int = 7, settle_ms: int = 700) -> None:
        if action_budget < 0:
            raise ValueError("action_budget must be non-negative")
        self.action_budget = action_budget
        self.settle_ms = settle_ms

    async def _ax_tree(self, context: BrowserContext, page: Page) -> list[dict[str, str]]:
        session = await context.new_cdp_session(page)
        try:
            await session.send("Accessibility.enable")
            payload = await session.send("Accessibility.getFullAXTree")
        finally:
            await session.detach()
        nodes: list[dict[str, str]] = []
        for node in payload.get("nodes", []):
            if node.get("ignored"):
                continue
            role = ((node.get("role") or {}).get("value") or "").strip()
            name = ((node.get("name") or {}).get("value") or "").strip()
            if role:
                nodes.append({"role": role.lower(), "name": name[:180]})
        return nodes

    @staticmethod
    async def _evaluate(frame: Frame, ax_nodes: list[dict[str, str]], history: list[BAPEAction],
                        frame_index: int, phase: str) -> dict[str, Any]:
        return await frame.evaluate(
            PLANNER_JS,
            {
                "axNodes": ax_nodes,
                "history": [asdict(item) for item in history],
                "frameIndex": frame_index,
                "phase": phase,
            },
        )

    @staticmethod
    def _digest(page: Page, ax_nodes: list[dict[str, str]]) -> str:
        content = json.dumps(
            {"urls": [frame.url for frame in page.frames], "ax": ax_nodes},
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()[:16]

    async def detect(self, context: BrowserContext, page: Page) -> BAPEResult:
        """Run read-state -> plan -> execute -> credential-detection until target or T_max."""

        actions: list[BAPEAction] = []
        observations: list[dict[str, Any]] = []
        last_digest = ""

        for step in range(self.action_budget + 1):
            try:
                ax_nodes = await self._ax_tree(context, page)
            except Exception:
                # Chromium-only CDP is the primary path. The JS policy still exposes
                # semantic roles/names for graceful operation in restricted runtimes.
                ax_nodes = []
            state_digest = self._digest(page, ax_nodes)
            frames = list(page.frames)
            fields: list[CredentialField] = []
            plans: list[tuple[int, Frame, dict[str, Any]]] = []
            metadata: dict[str, Any] = {}

            for frame_index, frame in enumerate(frames):
                try:
                    observed = await self._evaluate(frame, ax_nodes, actions, frame_index, "observe")
                    if frame == page.main_frame:
                        metadata = observed.get("metadata") or {}
                    for value in observed.get("fields") or []:
                        fields.append(CredentialField.from_mapping(value, frame, frame_index))
                except Exception:
                    continue

            observations.append(
                {
                    "step": step,
                    "state_digest": state_digest,
                    "ax_node_count": len(ax_nodes),
                    "frame_count": len(frames),
                    "credential_field_count": len(fields),
                    "metadata": metadata,
                }
            )
            if fields:
                return BAPEResult(True, fields, actions, observations, "credential_input_exposed")
            if step >= self.action_budget:
                break

            for frame_index, frame in enumerate(frames):
                try:
                    planned = await self._evaluate(frame, ax_nodes, actions, frame_index, "plan")
                    action = planned.get("action")
                    if action:
                        plans.append((int(action.get("score") or 0), frame, action))
                except Exception:
                    continue
            if not plans:
                return BAPEResult(False, [], actions, observations, "no_applicable_action")

            _, frame, planned = max(plans, key=lambda item: item[0])
            kind: ActionKind = planned["kind"]
            marker = planned.get("marker")
            selector = f'[data-phishcfp-id="{marker}"]' if marker else None
            action = BAPEAction(
                step=step + 1,
                kind=kind,
                selector=selector,
                frame_url=frame.url,
                accessible_name=str(planned.get("name") or ""),
                rationale=str(planned.get("rationale") or ""),
                state_digest=state_digest,
            )
            try:
                if kind in {"click", "dismiss"} and selector:
                    await frame.click(selector, timeout=3_000)
                elif kind == "input" and selector:
                    await frame.fill(selector, str(planned.get("value") or "continue"), timeout=3_000)
                elif kind == "scroll":
                    await frame.evaluate("() => window.scrollBy(0, Math.max(innerHeight * 0.85, 600))")
                action.succeeded = True
            except Exception as exc:
                action.error = f"{type(exc).__name__}: {str(exc)[:120]}"
            actions.append(action)
            await page.wait_for_timeout(self.settle_ms)

            if state_digest == last_digest and not action.succeeded:
                return BAPEResult(False, [], actions, observations, "stalled_state")
            last_digest = state_digest

        return BAPEResult(False, [], actions, observations, "action_budget_exhausted")


__all__ = ["BAPEAction", "BAPEDetector", "BAPEResult", "CredentialField"]
