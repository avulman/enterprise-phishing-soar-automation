import requests
import os

from enrichment.errors import EnrichmentError

SOURCE = "abuseipdb"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
REQUEST_TIMEOUT = 10


# read the API key at call time so a missing key fails the lookup (and the verdict goes to needs_review)
def _api_key() -> str:
    key = (os.getenv("ABUSEIPDB_API_KEY") or "").strip()
    if not key:
        raise EnrichmentError(SOURCE, "ABUSEIPDB_API_KEY is not set")
    return key


# query AbuseIPDB to retrieve abuse reputation and metadata for a given IP address
# raises EnrichmentError on any failure (missing key, timeout, 429, non-200, malformed response)
def abuseipdb_lookup(ip):
    headers = {
        "Key": _api_key(),           # API key authentication
        "Accept": "application/json" # request JSON response
    }
    params = {
        "ipAddress": ip,    # IP to check
        "maxAgeInDays": 90, # only consider reports within last N days
        "verbose": True     # include extra metadata (categories, usageType, etc.)
    }

    # send GET request with headers and query parameters
    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=REQUEST_TIMEOUT)
    except requests.Timeout:
        raise EnrichmentError(SOURCE, f"request timed out after {REQUEST_TIMEOUT}s")
    except requests.RequestException as e:
        raise EnrichmentError(SOURCE, f"request failed: {type(e).__name__}")

    if response.status_code == 429:
        raise EnrichmentError(SOURCE, "rate limited (HTTP 429)")
    if response.status_code != 200:
        raise EnrichmentError(SOURCE, f"unexpected HTTP {response.status_code}")

    # parse JSON and extract "data" object
    try:
        body = response.json()
    except ValueError:
        raise EnrichmentError(SOURCE, "response body is not valid JSON")

    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict):
        raise EnrichmentError(SOURCE, "response is missing data")

    # return only selected fields
    return {
        "abuseConfidenceScore": data.get("abuseConfidenceScore"),
        "totalReports": data.get("totalReports"),
        "country": data.get("countryCode"),
        "isp": data.get("isp")
    }
