#!/usr/bin/env python3
"""Dual-branch collaborative consistency verification for PhishCFP."""

from __future__ import annotations

import json
import re
import urllib.parse
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import tldextract
from playwright.async_api import Page


_ROOT = Path(__file__).resolve().parent
_TLD = tldextract.TLDExtract(
    cache_dir=None, suffix_list_urls=(), include_psl_private_domains=True
)


def registrable_domain(value: str) -> str:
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


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").lower()).strip()


def _registry_domain(value: str) -> str:
    """Cheap normalization for the already curated Censys domain registry."""

    host = (urllib.parse.urlparse(value).hostname or value).lower().strip().strip(".")
    return host.removeprefix("*.")


@dataclass(slots=True)
class BrandEvidence:
    title: str
    og_site_name: str
    favicon_url: str
    favicon_host: str


@dataclass(slots=True)
class BrandVote:
    brand: str | None
    votes: dict[str, str | None]
    counts: dict[str, int]
    available_sources: int


@dataclass(slots=True)
class ConsistencyDecision:
    label: str
    branch: str
    reason: str
    claimed_brand: str | None
    brand_votes: dict[str, str | None]
    page_domain: str
    credential_destinations: list[str]
    official_domains_checked: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


BRAND_EVIDENCE_JS = r"""
() => {
  const og = document.querySelector('meta[property="og:site_name"],meta[name="og:site_name"]');
  const icon = document.querySelector('link[rel~="icon"],link[rel="shortcut icon"]');
  return {
    title: document.title || '',
    ogSiteName: og?.content || '',
    faviconUrl: icon?.href || ''
  };
}
"""


async def collect_brand_evidence(page: Page) -> BrandEvidence:
    """Collect the three metadata sources specified in Section 4.4.1."""

    raw = await page.main_frame.evaluate(BRAND_EVIDENCE_JS)
    favicon_url = str(raw.get("faviconUrl") or "")
    return BrandEvidence(
        title=str(raw.get("title") or ""),
        og_site_name=str(raw.get("ogSiteName") or ""),
        favicon_url=favicon_url,
        favicon_host=(urllib.parse.urlparse(favicon_url).hostname or "").lower(),
    )


class BrandIdentifier:
    """Identify a well-known brand by voting over title, OpenGraph, and favicon host."""

    _ALIASES = {
        "office 365": "office365",
        "microsoft 365": "office365",
        "onedrive": "microsoft onedrive",
        "microsoft onedrive": "microsoft onedrive",
        "gmail": "google",
        "google mail": "google",
        "yahoo": "yahoo!",
        "linkedin": "linkedin corporation",
        "chase": "chase personal banking",
        "bank of america": "bank of america",
        "wells fargo": "wells fargo & company",
        "hsbc": "hsbc bank",
        "santander": "grupo santander",
        "mastercard": "mastercard international",
        "visa": "visa international service association",
        "ebay": "ebay",
    }

    def __init__(self, registry_path: Path | None = None) -> None:
        path = registry_path or (_ROOT / "brand_domains_list.json")
        with path.open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
        self.brand_domains: dict[str, set[str]] = {
            _normalize(brand): {_registry_domain(domain) for domain in domains if _registry_domain(domain)}
            for brand, domains in raw.items()
        }
        aliases = {_normalize(brand): _normalize(brand) for brand in self.brand_domains}
        aliases.update({_normalize(alias): _normalize(brand) for alias, brand in self._ALIASES.items()})
        self.aliases = {alias: brand for alias, brand in aliases.items() if brand in self.brand_domains}
        self._patterns = [
            (
                alias,
                brand,
                re.compile(r"(?<![0-9a-z])" + re.escape(alias) + r"(?![0-9a-z])", re.IGNORECASE),
            )
            for alias, brand in sorted(self.aliases.items(), key=lambda item: len(item[0]), reverse=True)
        ]

    def extract_one(self, text: str) -> str | None:
        normalized = _normalize(text)
        matches = [(len(alias), brand) for alias, brand, pattern in self._patterns if pattern.search(normalized)]
        return max(matches)[1] if matches else None

    def vote(self, evidence: BrandEvidence) -> BrandVote:
        sources = {
            "title": self.extract_one(evidence.title),
            "og_site_name": self.extract_one(evidence.og_site_name),
            "favicon_host": self.extract_one(evidence.favicon_host),
        }
        present = [brand for brand in sources.values() if brand]
        counts = Counter(present)
        if not counts:
            return BrandVote(None, sources, {}, 0)
        top_count = max(counts.values())
        winners = sorted(brand for brand, count in counts.items() if count == top_count)
        # Majority is evaluated over sources that contain recognizable identity
        # evidence; absent metadata does not vote against the remaining sources.
        brand = winners[0] if len(winners) == 1 and top_count > len(present) / 2 else None
        return BrandVote(brand, sources, dict(counts), len(present))

    def official_domains(self, brand: str) -> set[str]:
        return set(self.brand_domains.get(_normalize(brand), set()))

    def owns_domain(self, brand: str, destination: str) -> bool:
        official = self.official_domains(brand)
        return any(
            domain == destination
            or domain.endswith("." + destination)
            or destination.endswith("." + domain)
            for domain in official
        )


class ConsistencyVerifier:
    """Route known brands to Brand->Destination and other sites to page-domain->Destination verification."""

    def __init__(self, brand_identifier: BrandIdentifier | None = None) -> None:
        self.brand_identifier = brand_identifier or BrandIdentifier()

    def verify(
        self,
        page_url: str,
        credential_destinations: list[str],
        evidence: BrandEvidence,
    ) -> ConsistencyDecision:
        page_domain = registrable_domain(page_url)
        destinations = sorted({registrable_domain(item) for item in credential_destinations if registrable_domain(item)})
        vote = self.brand_identifier.vote(evidence)

        # We define failure to expose/trace a target flow within the bounded process as a benign result.
        if not destinations:
            return ConsistencyDecision(
                "benign",
                "no_observed_credential_flow",
                "no Canary-bearing credential destination was observed",
                vote.brand,
                vote.votes,
                page_domain,
                [],
                0,
            )

        if vote.brand:
            official = self.brand_identifier.official_domains(vote.brand)
            inconsistent = [
                destination
                for destination in destinations
                if not self.brand_identifier.owns_domain(vote.brand, destination)
            ]
            if inconsistent:
                return ConsistencyDecision(
                    "phish",
                    "brand_credential_destination",
                    f"claimed brand '{vote.brand}' sends credentials outside its official-domain set: {inconsistent}",
                    vote.brand,
                    vote.votes,
                    page_domain,
                    destinations,
                    len(official),
                )
            return ConsistencyDecision(
                "benign",
                "brand_credential_destination",
                f"all credential destinations are official domains of '{vote.brand}'",
                vote.brand,
                vote.votes,
                page_domain,
                destinations,
                len(official),
            )

        inconsistent = [destination for destination in destinations if destination != page_domain]
        if inconsistent:
            return ConsistencyDecision(
                "phish",
                "page_domain_credential_destination",
                f"credential destination is inconsistent with page domain '{page_domain}': {inconsistent}",
                None,
                vote.votes,
                page_domain,
                destinations,
                0,
            )
        return ConsistencyDecision(
            "benign",
            "page_domain_credential_destination",
            "credential destination is consistent with the page domain",
            None,
            vote.votes,
            page_domain,
            destinations,
            0,
        )


_DEFAULT_VERIFIER: ConsistencyVerifier | None = None


def classify_record(record: dict[str, Any]) -> ConsistencyDecision:

    consistency = record.get("consistency") or {}
    destinations = (
        consistency.get("credential_destinations")
        or record.get("credential_destinations")
        or [
            edge_domain
            for item in (record.get("credential_flow_edges") or [])
            if (edge_domain := item.get("destination_domain") or item.get("dest_etld1"))
        ]
    )
    candidates = consistency.get("claimed_brands") or record.get("claimed_brand_candidates") or []
    title = str(record.get("title") or "")
    og_site_name = str(record.get("og_site_name") or "")
    favicon_host = str(record.get("favicon_host") or "")

    if candidates:
        if not title:
            title = str(candidates[0])
        if not og_site_name:
            og_site_name = str(candidates[0])
    evidence = BrandEvidence(title, og_site_name, "", favicon_host)
    page_url = str(record.get("final_url") or record.get("url") or consistency.get("page_etld1") or "")
    global _DEFAULT_VERIFIER
    if _DEFAULT_VERIFIER is None:
        _DEFAULT_VERIFIER = ConsistencyVerifier()
    return _DEFAULT_VERIFIER.verify(page_url, list(destinations or []), evidence)


__all__ = [
    "BrandEvidence",
    "BrandIdentifier",
    "BrandVote",
    "ConsistencyDecision",
    "ConsistencyVerifier",
    "classify_record",
    "collect_brand_evidence",
    "registrable_domain",
]
