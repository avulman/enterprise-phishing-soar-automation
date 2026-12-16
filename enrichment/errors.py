# enrichment/errors.py
import logging
from typing import Any, Dict, List

logger = logging.getLogger("enrichment")


# raised by an enrichment client when a lookup could not be completed (missing key, timeout, 429, HTTP error, bad response)
class EnrichmentError(Exception):
    def __init__(self, source: str, reason: str):
        self.source = source
        self.reason = reason
        super().__init__(f"{source}: {reason}")


# log a failed lookup and append it to a summary's error list, so scoring can fail closed instead of reading it as clean
def record_failure(errors: List[Dict[str, Any]], source: str, indicator: str, reason: str) -> None:
    logger.warning("enrichment failed: source=%s indicator=%s reason=%s", source, indicator, reason)
    errors.append({"source": source, "indicator": indicator, "reason": reason})
