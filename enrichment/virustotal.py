import os
import base64
from typing import Any, Dict, Optional

import requests
from dotenv import load_dotenv

from enrichment.errors import EnrichmentError

# load .env file
load_dotenv()

SOURCE = "virustotal"
VT_BASE_URL = "https://www.virustotal.com/api/v3"
REQUEST_TIMEOUT = 10


# read the API key at call time so a missing key fails the lookup (and the verdict goes to needs_review)
def _api_key() -> str:
    key = (os.getenv("VIRUSTOTAL_API_KEY") or "").strip()
    if not key:
        raise EnrichmentError(SOURCE, "VIRUSTOTAL_API_KEY is not set")
    return key


# GET a VirusTotal v3 object and return its "attributes" dict
# returns None when VT has no record of the object (HTTP 404); raises EnrichmentError on every other failure
def _vt_get_attributes(path: str) -> Optional[Dict[str, Any]]:
    headers = {"x-apikey": _api_key()}

    try:
        response = requests.get(f"{VT_BASE_URL}/{path}", headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.Timeout:
        raise EnrichmentError(SOURCE, f"request timed out after {REQUEST_TIMEOUT}s")
    except requests.RequestException as e:
        raise EnrichmentError(SOURCE, f"request failed: {type(e).__name__}")

    if response.status_code == 404:
        return None
    if response.status_code == 429:
        raise EnrichmentError(SOURCE, "rate limited (HTTP 429)")
    if response.status_code != 200:
        raise EnrichmentError(SOURCE, f"unexpected HTTP {response.status_code}")

    try:
        data = response.json()
    except ValueError:
        raise EnrichmentError(SOURCE, "response body is not valid JSON")

    attrs = (data.get("data") or {}).get("attributes") if isinstance(data, dict) else None
    if not isinstance(attrs, dict):
        raise EnrichmentError(SOURCE, "response is missing data.attributes")
    return attrs


# return last_analysis_stats from VT attributes, or raise if a found object has no usable stats
def _require_stats(attrs: Dict[str, Any]) -> Dict[str, Any]:
    stats = attrs.get("last_analysis_stats")
    if not isinstance(stats, dict):
        raise EnrichmentError(SOURCE, "response is missing last_analysis_stats")
    return stats


# query URL in VirusTotal
def vt_lookup_url(url: str):
    # VT expects a URL identifier: base64(url) with urlsafe alphabet and stripped "=" padding
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    attrs = _vt_get_attributes(f"urls/{url_id}")
    return _require_stats(attrs) if attrs is not None else None


# query domain in VirusTotal
def vt_lookup_domain(domain: str):
    attrs = _vt_get_attributes(f"domains/{domain}")
    return _require_stats(attrs) if attrs is not None else None


# query IP in VirusTotal
def vt_lookup_ip(ip: str):
    attrs = _vt_get_attributes(f"ip_addresses/{ip}")
    return _require_stats(attrs) if attrs is not None else None


# query file hash in VirusTotal
def vt_lookup_file_hash(file_hash: str):
    attrs = _vt_get_attributes(f"files/{file_hash}")
    if attrs is None:
        return None

    return {
        "last_analysis_stats": _require_stats(attrs),
        "meaningful_name": attrs.get("meaningful_name"),
        "type_description": attrs.get("type_description"),
        "size": attrs.get("size"),
    }


# convert VirusTotal analysis stats into normalized verdict object
def vt_score_verdict(stats: dict):
    if not stats or not isinstance(stats, dict):
        return {
            "verdict": "NO_DATA",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0
        }

    # extract detection counts
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    # verdict scoring
    if malicious >= 2:
        verdict = "MALICIOUS"
    elif suspicious >= 1:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    # return structured verdict object
    return {
        "verdict": verdict,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected
    }
