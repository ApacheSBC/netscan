"""Optional NVD keyword candidates; not proof of affected versions."""

from __future__ import annotations

import time
from typing import Any, Dict, List

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT_SECONDS = 10
REQUEST_DELAY_SECONDS = 6.0


class LookupError(RuntimeError):
    """An NVD query failed or returned an unexpected response."""


def _extract_description(cve_item: Dict[str, Any]) -> str:
    descriptions = cve_item.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en" and desc.get("value"):
            return str(desc["value"])
    return "No English description available."


def _extract_severity(cve_item: Dict[str, Any]) -> str:
    metrics = cve_item.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key, []):
            value = entry.get("cvssData", {}).get("baseSeverity") or entry.get("baseSeverity")
            if value:
                return str(value)
    return "Unknown"


def lookup_cves(keyword: str, max_results: int = 3) -> List[Dict[str, str]]:
    """Fetch bounded keyword candidates, sending no host address to NVD."""
    params = {"keywordSearch": keyword, "resultsPerPage": max_results}
    try:
        response = requests.get(NVD_API_URL, params=params, timeout=REQUEST_TIMEOUT_SECONDS, allow_redirects=False)
        if response.status_code != 200:
            raise LookupError("NVD request unsuccessful")
        payload = response.json()
        vulnerabilities = payload["vulnerabilities"]
        if not isinstance(vulnerabilities, list):
            raise ValueError("invalid vulnerabilities list")
        return [{
            "cve_id": str(item["cve"]["id"]),
            "description": _extract_description(item["cve"]),
            "severity": _extract_severity(item["cve"]),
            "published": str(item["cve"].get("published", "Unknown")),
        } for item in vulnerabilities[:max_results]]
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise LookupError("NVD request or response failed") from exc


def enrich_results(assessed_results: List[Dict[str, Any]], max_cves: int = 3) -> List[Dict[str, Any]]:
    """Deduplicate keyword requests, rate-space every request and preserve failures."""
    if not 1 <= max_cves <= 5:
        raise ValueError("max_cves must be between 1 and 5")
    cache = {}
    enriched = []
    for finding in assessed_results:
        item = dict(finding)
        item["cves"] = []
        keyword = str(item.get("product_version") or item.get("service") or "").strip()[:160]
        if item.get("state") != "open" or not keyword:
            item["cve_status"] = "not applicable"
        else:
            if keyword not in cache:
                if cache:
                    time.sleep(REQUEST_DELAY_SECONDS)
                try:
                    candidates = lookup_cves(keyword, max_results=max_cves)
                    cache[keyword] = (candidates, "keyword candidates" if candidates else "no keyword matches")
                except LookupError:
                    cache[keyword] = ([], "lookup failed")
            item["cves"], item["cve_status"] = cache[keyword]
        enriched.append(item)
    return enriched
