"""Entry point for the RDAP ETL pipeline."""
from __future__ import annotations

from rdap_etl.extract import extract_metrics
from rdap_etl.transform import transform_data
from rdap_etl.load import load_to_mongo
from rdap_etl.config import logger


def main() -> int:
    logger.info("🚀 Starting RDAP ETL pipeline...")
    raw = extract_metrics()
    transformed = transform_data(raw)
    inserted = load_to_mongo(transformed)

    if inserted is None:
        logger.error("ETL pipeline finished with errors.")
        return 1

    logger.info("✅ ETL pipeline completed successfully. Inserted: %s", inserted)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
