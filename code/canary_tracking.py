#!/usr/bin/env python3
"""High-entropy Canary generation, outbound capture, and mapping resolution."""

from __future__ import annotations

import base64
import math
import re
import secrets
import string
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

import tldextract
from playwright.async_api import BrowserContext, Frame, Page


@dataclass(slots=True)
class CredentialField:
    """A visible credential input component located by SECD."""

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


EXTRACT_FIELDS_JS = r"""
(agentIds) => {
  const norm = (s) => String(s || '').toLowerCase().replace(/\s+/g, ' ').trim();
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.display !== 'none' &&
      style.visibility !== 'hidden' && style.opacity !== '0' && !el.disabled;
  };
  const accessibleName = (el) => {
    const labelled = norm(el.getAttribute('aria-labelledby'));
    const pieces = [];
    if (labelled) {
      pieces.push(...labelled.split(/\s+/).map(id => document.getElementById(id)?.innerText || ''));
    }
    if (el.labels) pieces.push(...Array.from(el.labels).map(label => label.innerText || ''));
    pieces.push(
      el.getAttribute('aria-label'),
      el.placeholder,
      el.name,
      el.id,
      el.getAttribute('autocomplete'),
      el.getAttribute('title')
    );
    return norm(pieces.filter(Boolean).join(' ')).slice(0, 180);
  };
  const roleOf = (el) => {
    const explicit = norm(el.getAttribute('role'));
    if (explicit) return explicit;
    if (el.matches('textarea')) return 'textbox';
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
    return 'credential';
  };
  const markerFor = (el) => {
    if (!el.dataset.phishcfpId) {
      window.__phishcfpSequence = (window.__phishcfpSequence || 0) + 1;
      el.dataset.phishcfpId = `pcfp-0-${window.__phishcfpSequence}`;
    }
    return el.dataset.phishcfpId;
  };
  let formSequence = 0;
  for (const form of document.querySelectorAll('form')) {
    if (!form.dataset.phishcfpForm) form.dataset.phishcfpForm = `form-0-${++formSequence}`;
  }
  const seen = new Set();
  const fields = [];
  for (const agentId of agentIds || []) {
    const raw = document.querySelector(`[data-agent-id="${agentId}"]`);
    if (!raw) continue;
    let target = raw;
    if (!raw.matches('input:not([type=hidden]), textarea, [contenteditable="true"]')) {
      const inner = raw.querySelector('input:not([type=hidden]), textarea, [contenteditable="true"]');
      if (inner && visible(inner)) {
        target = inner;
      } else {
        continue;
      }
    }
    if (!visible(target) || seen.has(target)) continue;
    seen.add(target);
    const name = accessibleName(target);
    fields.push({
      marker: markerFor(target),
      kind: classifyCredential(target, name),
      role: roleOf(target),
      name,
      type: norm(target.type) || 'text',
      autocomplete: norm(target.getAttribute('autocomplete')),
      inputMode: norm(target.inputMode),
      pattern: target.getAttribute('pattern') || '',
      minLength: Math.max(0, target.minLength || 0),
      maxLength: Math.max(0, target.maxLength || 0),
      required: !!target.required,
      formId: target.closest('form')?.dataset.phishcfpForm || ''
    });
  }
  return fields;
}
"""


async def extract_credential_fields(page: Page, agent_ids: list[int]) -> list[CredentialField]:
    """Convert SECD-predicted DOM agent IDs on the live page into CredentialField descriptors."""

    if not agent_ids:
        return []
    frame = page.main_frame
    frames = list(page.frames)
    frame_index = frames.index(frame) if frame in frames else 0
    raw_fields = await frame.evaluate(EXTRACT_FIELDS_JS, list(agent_ids))
    return [CredentialField.from_mapping(item, frame, frame_index) for item in (raw_fields or [])]


_TLD = tldextract.TLDExtract(
    cache_dir=None, suffix_list_urls=(), include_psl_private_domains=True
)


def registrable_domain(value: str) -> str:
    """Return eTLD+1 for either a URL or hostname without network PSL updates."""

    try:
        host = urllib.parse.urlparse(value).hostname or value.split("/", 1)[0]
        extracted = _TLD(host)
        return (
            getattr(extracted, "top_domain_under_public_suffix", None)
            or extracted.domain
            or host
        ).lower()
    except Exception:
        return ""


@dataclass(slots=True)
class CanaryValue:
    field: CredentialField
    value: str
    entropy_bits: float
    browser_valid: bool

    def public_dict(self) -> dict[str, Any]:
        result = asdict(self.field)
        result.update(
            {
                "canary": self.value,
                "estimated_entropy_bits": round(self.entropy_bits, 2),
                "browser_valid": self.browser_valid,
            }
        )
        return result


@dataclass(slots=True)
class OutboundRequest:
    url: str
    method: str
    post_data: str
    headers: dict[str, str]
    resource_type: str


@dataclass(slots=True)
class RedirectHop:
    source: str
    destination: str
    status: int


@dataclass(slots=True)
class CredentialFlowEdge:
    field_kind: str
    destination_url: str
    destination_domain: str
    method: str
    resource_type: str
    matched_in: str
    encoding: str


@dataclass(slots=True)
class CanaryTrackingResult:
    canaries: list[CanaryValue] = field(default_factory=list)
    credential_flow_edges: list[CredentialFlowEdge] = field(default_factory=list)
    credential_destinations: list[str] = field(default_factory=list)
    redirects: list[RedirectHop] = field(default_factory=list)
    request_count: int = 0
    submission_actions: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sensitive_inputs": [item.public_dict() for item in self.canaries],
            "credential_flow_edges": [asdict(item) for item in self.credential_flow_edges],
            "credential_destinations": self.credential_destinations,
            "redirects": [asdict(item) for item in self.redirects],
            "request_count": self.request_count,
            "submission_actions": self.submission_actions,
            "errors": self.errors,
        }


class CanaryGenerator:
    """Constraint-aware uniform sampling over practical field-specific spaces."""

    _ALNUM = string.ascii_letters + string.digits
    _PASSWORD = string.ascii_letters + string.digits + "!@#$%_-"

    @staticmethod
    def _length(field: CredentialField, default: int, ceiling: int = 48) -> int:
        length = max(default, field.min_length or 0)
        if field.max_length > 0:
            length = min(length, field.max_length)
        return max(1, min(length, ceiling))

    @staticmethod
    def _uniform(alphabet: str, length: int) -> tuple[str, float]:
        return "".join(secrets.choice(alphabet) for _ in range(length)), length * math.log2(len(alphabet))

    @staticmethod
    def _digit_length(field: CredentialField, default: int) -> int:
        match = re.search(r"\\d\{(\d+)(?:,(\d+))?\}", field.pattern)
        if match:
            return int(match.group(1))
        return CanaryGenerator._length(field, default, 24)

    @staticmethod
    def _simple_pattern_space(field: CredentialField) -> tuple[str, int] | None:
        """Interpret common HTML patterns without pretending to solve arbitrary regexes."""

        pattern = field.pattern.strip().removeprefix("^").removesuffix("$")
        match = re.fullmatch(r"(\\d|\\w|\[[^\]]+\])\{(\d+)(?:,(\d+))?\}", pattern)
        if not match:
            return None
        token, minimum, maximum = match.group(1), int(match.group(2)), match.group(3)
        length = int(maximum or minimum)
        if field.max_length > 0:
            length = min(length, field.max_length)
        length = max(length, field.min_length or 0)
        if token == r"\d" or token == "[0-9]":
            alphabet = string.digits
        elif token == r"\w":
            alphabet = string.ascii_letters + string.digits + "_"
        else:
            body = token[1:-1]
            alphabet = ""
            if "A-Z" in body:
                alphabet += string.ascii_uppercase
            if "a-z" in body:
                alphabet += string.ascii_lowercase
            if "0-9" in body:
                alphabet += string.digits
            literals = re.sub(r"A-Z|a-z|0-9", "", body).replace("\\", "")
            alphabet += literals
        alphabet = "".join(dict.fromkeys(alphabet))
        return (alphabet, length) if alphabet and length > 0 else None

    @staticmethod
    def _luhn(prefix: str = "4", length: int = 16) -> tuple[str, float]:
        length = max(13, length)
        body = prefix + "".join(secrets.choice(string.digits) for _ in range(length - len(prefix) - 1))
        total = 0
        parity = (len(body) + 1) % 2
        for index, char in enumerate(body):
            digit = int(char)
            if index % 2 == parity:
                digit *= 2
                if digit > 9:
                    digit -= 9
            total += digit
        check = str((10 - total % 10) % 10)
        return body + check, (length - len(prefix) - 1) * math.log2(10)

    def generate(self, field: CredentialField) -> tuple[str, float]:
        kind = field.kind
        pattern_space = self._simple_pattern_space(field)
        if pattern_space and kind != "email":
            return self._uniform(*pattern_space)
        if kind == "email":
            domain = "@example.com"
            total_length = self._length(field, 30, 64)
            local_length = max(8, total_length - len(domain))
            if field.max_length and local_length + len(domain) > field.max_length:
                domain = "@x.co"
                local_length = max(1, field.max_length - len(domain))
            local, entropy = self._uniform(string.ascii_lowercase + string.digits, local_length)
            return local + domain, entropy
        if kind in {"otp", "phone"}:
            length = self._digit_length(field, 6 if kind == "otp" else 12)
            return self._uniform(string.digits, length)
        if kind == "card":
            return self._luhn(length=self._digit_length(field, 16))
        if kind == "seed":
            parts = [self._uniform(string.ascii_lowercase, 5)[0] for _ in range(12)]
            return " ".join(parts), 12 * 5 * math.log2(26)
        if kind == "username":
            return self._uniform(self._ALNUM, self._length(field, 20))

        # Password/generic credential: sampling over a uniform alphabet
        # while satisfying common complexity constraints.
        length = self._length(field, 24)
        for _ in range(128):
            value, entropy = self._uniform(self._PASSWORD, length)
            if any(c.islower() for c in value) and any(c.isupper() for c in value) and any(c.isdigit() for c in value):
                return value, entropy
        return self._uniform(self._PASSWORD, length)


def encoding_variants(canary: str) -> dict[str, str]:
    """Compute Gamma(c): raw, each Phi transform, and every pairwise composition."""

    transforms: dict[str, Callable[[str], str]] = {
        "plaintext": lambda value: value,
        "quote_plus": urllib.parse.quote_plus,
        "double_url": lambda value: urllib.parse.quote(urllib.parse.quote(value, safe=""), safe=""),
        "base64": lambda value: base64.b64encode(value.encode("utf-8")).decode("ascii"),
    }
    variants: dict[str, str] = {"plaintext": canary}
    for name, transform in transforms.items():
        variants[name] = transform(canary)
    for outer_name, outer in transforms.items():
        for inner_name, inner in transforms.items():
            variants[f"{outer_name}_after_{inner_name}"] = outer(inner(canary))
    # Preserve one label per distinct byte sequence; substring matching does not
    # benefit from duplicate representations.
    unique: dict[str, str] = {}
    seen: set[str] = set()
    for label, value in variants.items():
        if value and value not in seen:
            unique[label] = value
            seen.add(value)
    return unique


SUBMIT_JS = r"""
(fieldSelector) => {
  const field = document.querySelector(fieldSelector);
  if (!field) return null;
  const visible = (el) => {
    const r = el.getBoundingClientRect(), s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden';
  };
  const form = field.closest('form');
  const root = form || document;
  const controls = Array.from(root.querySelectorAll(
    'button,input[type=submit],input[type=button],[role=button]')).filter(visible);
  const preferred = controls.find(el => {
    const text = `${el.innerText || ''} ${el.value || ''} ${el.getAttribute('aria-label') || ''}`.toLowerCase();
    return (el.type || '').toLowerCase() === 'submit' ||
      /log\s?in|sign\s?in|continue|next|submit|verify|confirm|登录|登入|继续|下一步|提交|验证|确认/.test(text);
  }) || controls[0];
  if (!preferred) return null;
  if (!preferred.dataset.phishcfpId) {
    window.__phishcfpSequence = (window.__phishcfpSequence || 0) + 1;
    preferred.dataset.phishcfpId = `pcfp-submit-${window.__phishcfpSequence}`;
  }
  return `[data-phishcfp-id="${preferred.dataset.phishcfpId}"]`;
}
"""


class CredentialTracker:
    """Capture a browser context, inject valid Canary, and resolve its destination."""

    def __init__(self, context: BrowserContext, max_requests: int = 2_000, settle_ms: int = 2_000) -> None:
        self.context = context
        self.max_requests = max_requests
        self.settle_ms = settle_ms
        self.generator = CanaryGenerator()
        self.requests: list[OutboundRequest] = []
        self.redirects: list[RedirectHop] = []
        self._installed = False

    def _on_request(self, request: Any) -> None:
        if len(self.requests) >= self.max_requests:
            return
        try:
            self.requests.append(
                OutboundRequest(
                    url=request.url,
                    method=request.method,
                    post_data=request.post_data or "",
                    headers=dict(request.headers),
                    resource_type=request.resource_type,
                )
            )
        except Exception:
            return

    def _on_response(self, response: Any) -> None:
        try:
            if 300 <= response.status < 400:
                location = response.headers.get("location", "")
                if location:
                    self.redirects.append(
                        RedirectHop(response.url, urllib.parse.urljoin(response.url, location), response.status)
                    )
        except Exception:
            return

    def install(self) -> None:
        if self._installed:
            return
        self.context.on("request", self._on_request)
        self.context.on("response", self._on_response)
        self._installed = True

    def close(self) -> None:
        if not self._installed:
            return
        self.context.remove_listener("request", self._on_request)
        self.context.remove_listener("response", self._on_response)
        self._installed = False

    @staticmethod
    def _resolve_frame(page: Page, field: CredentialField) -> Frame | None:
        frames = list(page.frames)
        if 0 <= field.frame_index < len(frames) and frames[field.frame_index].url == field.frame_url:
            return frames[field.frame_index]
        return next((frame for frame in frames if frame.url == field.frame_url), None)

    async def _inject_one(self, page: Page, field: CredentialField) -> CanaryValue:
        frame = self._resolve_frame(page, field)
        if frame is None:
            raise RuntimeError(f"frame disappeared before Canary injection: {field.frame_url}")
        last_value, last_entropy = "", 0.0
        for _ in range(32):
            value, entropy = self.generator.generate(field)
            last_value, last_entropy = value, entropy
            await frame.fill(field.selector, value, timeout=3_000)
            valid = bool(
                await frame.eval_on_selector(
                    field.selector,
                    "el => typeof el.checkValidity === 'function' ? el.checkValidity() : true",
                )
            )
            if valid:
                return CanaryValue(field, value, entropy, True)
        raise RuntimeError(
            f"unable to sample a browser-valid Canary after 32 attempts "
            f"(pattern={field.pattern!r}, last_length={len(last_value)}, entropy={last_entropy:.2f})"
        )

    async def _submit(self, page: Page, canaries: list[CanaryValue], result: CanaryTrackingResult) -> None:
        attempted: set[tuple[str, str]] = set()
        for canary in canaries:
            field = canary.field
            frame = self._resolve_frame(page, field)
            if frame is None:
                continue
            form_key = (field.frame_url, field.form_id or field.selector)
            if form_key in attempted:
                continue
            attempted.add(form_key)
            try:
                submit_selector = await frame.evaluate(SUBMIT_JS, field.selector)
                if submit_selector:
                    await frame.click(submit_selector, timeout=3_000)
                    result.submission_actions.append(f"click:{submit_selector}")
                else:
                    await frame.press(field.selector, "Enter", timeout=3_000)
                    result.submission_actions.append(f"enter:{field.selector}")
                await page.wait_for_timeout(self.settle_ms)
            except Exception as exc:
                result.errors.append(f"submit:{type(exc).__name__}:{str(exc)[:120]}")

    @staticmethod
    def _match(requests: list[OutboundRequest], canaries: list[CanaryValue]) -> list[CredentialFlowEdge]:
        edges: list[CredentialFlowEdge] = []
        seen: set[tuple[str, str, str, str]] = set()
        for canary in canaries:
            variants = encoding_variants(canary.value)
            for request in requests:
                payloads = {
                    "url": request.url,
                    "post_data": request.post_data,
                    "headers": "\n".join(f"{key}: {value}" for key, value in request.headers.items()),
                }
                for encoding, needle in variants.items():
                    matched_in = next((name for name, payload in payloads.items() if needle in payload), None)
                    if not matched_in:
                        continue
                    key = (canary.field.kind, request.url, matched_in, needle)
                    if key in seen:
                        continue
                    seen.add(key)
                    edges.append(
                        CredentialFlowEdge(
                            field_kind=canary.field.kind,
                            destination_url=request.url,
                            destination_domain=registrable_domain(request.url),
                            method=request.method,
                            resource_type=request.resource_type,
                            matched_in=matched_in,
                            encoding=encoding,
                        )
                    )
                    break
        return edges

    async def trace(self, page: Page, fields: list[CredentialField]) -> CanaryTrackingResult:
        if not self._installed:
            self.install()
        result = CanaryTrackingResult()
        for field in fields:
            try:
                result.canaries.append(await self._inject_one(page, field))
            except Exception as exc:
                result.errors.append(f"inject:{field.kind}:{type(exc).__name__}:{str(exc)[:120]}")
        if result.canaries:
            await self._submit(page, result.canaries, result)
        result.credential_flow_edges = self._match(self.requests, result.canaries)
        result.credential_destinations = sorted(
            {edge.destination_domain for edge in result.credential_flow_edges if edge.destination_domain}
        )
        result.redirects = list(self.redirects)
        result.request_count = len(self.requests)
        return result


__all__ = [
    "CanaryGenerator",
    "CanaryTrackingResult",
    "CredentialField",
    "CredentialFlowEdge",
    "CredentialTracker",
    "encoding_variants",
    "extract_credential_fields",
    "registrable_domain",
]
