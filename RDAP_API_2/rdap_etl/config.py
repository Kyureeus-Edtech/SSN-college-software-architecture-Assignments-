"""Configuration and logging for rdap_etl.

Loads environment variables from a .env file and exposes common constants.
"""
from __future__ import annotations

import os
import logging
from dotenv import load_dotenv

load_dotenv()

# RDAP base URL (default: rdap.org) - strip trailing slash
BASE_URL: str = os.getenv("RDAP_BASE", "https://rdap.org").rstrip('/')

# MongoDB connection settings
MONGO_URI: str = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB: str = os.getenv("MONGO_DB", "rdap_db")
MONGO_COLLECTION: str = os.getenv("MONGO_COLLECTION", "rdap_raw")

# HTTP headers for RDAP
RDAP_HEADERS = {"Accept": "application/rdap+json, application/json"}

# Logging
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s - %(message)s",
)
logger = logging.getLogger("rdap_etl")
