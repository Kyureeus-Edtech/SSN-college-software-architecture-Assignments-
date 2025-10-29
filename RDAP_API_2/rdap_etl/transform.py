"""Transform phase: normalize and enrich RDAP records."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Iterable, List

from .config import logger


def transform_data(results: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Adds ingestion metadata to each record and a brief summary.

    - Adds `ingested_at` in UTC (ISO 8601 Z format).
    - Adds `summary_keys` for successful JSON responses (first 10 keys).
    """
    ingested_at = datetime.utcnow().isoformat() + "Z"
    transformed: List[Dict[str, Any]] = []

    for item in results:
        record = dict(item)  # shallow copy
        record["ingested_at"] = ingested_at

        if record.get("status") == "ok" and isinstance(record.get("data"), dict):
            record["summary_keys"] = list(record["data"].keys())[:10]

        transformed.append(record)

    logger.info("Transformed %d records", len(transformed))
    return transformed
