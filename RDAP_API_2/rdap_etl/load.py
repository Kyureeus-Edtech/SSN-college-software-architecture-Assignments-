"""Load phase: write transformed RDAP records into MongoDB."""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional
from pymongo import MongoClient, errors

from .config import MONGO_DB, MONGO_COLLECTION, MONGO_URI, logger


def load_to_mongo(records: Iterable[Dict[str, Any]]) -> Optional[int]:
    """Insert transformed records into MongoDB.

    Returns the number of inserted documents, or None on failure.
    """
    docs: List[Dict[str, Any]] = list(records)
    if not docs:
        logger.warning("No records to insert into MongoDB.")
        return 0

    try:
        with MongoClient(MONGO_URI) as client:
            db = client[MONGO_DB]
            coll = db[MONGO_COLLECTION]
            result = coll.insert_many(docs, ordered=False)
            inserted = len(result.inserted_ids)
            logger.info("Inserted %d documents into %s.%s", inserted, MONGO_DB, MONGO_COLLECTION)
            return inserted
    except errors.PyMongoError as e:
        logger.exception("Failed to insert documents into MongoDB: %s", e)
        return None
