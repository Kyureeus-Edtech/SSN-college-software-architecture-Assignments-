"""Extract phase: query RDAP endpoints."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple
import requests

from .config import BASE_URL, RDAP_HEADERS, logger


def build_url(kind: str, identifier: str) -> str:
    identifier = str(identifier).strip()
    return f"{BASE_URL}/{kind}/{identifier}"


def query_rdap(kind: str, identifier: str, timeout: int = 10) -> Dict[str, Any]:
    """Query a single RDAP endpoint and return a structured dict with metadata.

    Returns a dict with keys: kind, identifier, url, status (ok|error), data or error.
    """
    url = build_url(kind, identifier)
    logger.debug("Querying RDAP: %s", url)
    try:
        resp = requests.get(url, headers=RDAP_HEADERS, timeout=timeout)
        resp.raise_for_status()
        return {
            "kind": kind,
            "identifier": identifier,
            "url": url,
            "status": "ok",
            "data": resp.json(),
        }
    except requests.RequestException as e:
        status_code = None
        try:
            status_code = e.response.status_code if e.response is not None else None
        except Exception:
            status_code = None

        logger.warning("RDAP query failed for %s %s: %s", kind, identifier, e)
        return {
            "kind": kind,
            "identifier": identifier,
            "url": url,
            "status": "error",
            "error": str(e),
            "status_code": status_code,
        }


def extract_metrics(targets: Optional[Sequence[Tuple[str, str]]] = None) -> List[Dict[str, Any]]:
    """Extracts RDAP records for given targets.

    Defaults to 3 test queries (domain, ip, entity).
    """
    if targets is None:
        targets = [
            ("domain", "example.com"),
            ("ip", "8.8.8.8"),
            ("entity", "arin"),
        ]

    results: List[Dict[str, Any]] = []
    for kind, identifier in targets:
        results.append(query_rdap(kind, identifier))

    logger.info("Extracted %d RDAP records", len(results))
    return results
