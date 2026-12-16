# config.py
# Single location for every scoring threshold and weight, and the list of required environment variables.
# Change values here, not in the modules that use them.
import os

from dotenv import load_dotenv

# --- Environment variables (names must match .env.example and README) -------------
REQUIRED_ENV_VARS = (
    "TENANT_ID",            # Azure AD tenant (Directory) ID
    "CLIENT_ID",            # App Registration client ID
    "CLIENT_SECRET",        # App Registration client secret value
    "MAILBOX",              # reporting mailbox that receives the report wrapper emails
    "SN_INSTANCE",          # ServiceNow instance URL, e.g. https://dev12345.service-now.com
    "SN_CLIENT_ID",         # ServiceNow OAuth client ID
    "SN_CLIENT_SECRET",     # ServiceNow OAuth client secret
    "VIRUSTOTAL_API_KEY",   # VirusTotal API v3 key
    "ABUSEIPDB_API_KEY",    # AbuseIPDB API v2 key
)


# return the names of required environment variables that are unset or empty (reads .env first)
def missing_required_env() -> list:
    load_dotenv()
    return [name for name in REQUIRED_ENV_VARS if not (os.getenv(name) or "").strip()]


# stop at startup with one clear message listing every missing variable, instead of failing mid-run
def validate_env() -> None:
    missing = missing_required_env()
    if missing:
        raise SystemExit(
            "Missing required environment variable(s): " + ", ".join(missing) + "\n"
            "Copy .env.example to .env and set a value for each of them."
        )


# --- Verdict tiers ---------------------------------------------------------------
# malicious    : score >= MALICIOUS_MIN_SCORE (strong or corroborated evidence)
# needs_review : score >= NEEDS_REVIEW_MIN_SCORE (a single weak signal), or any enrichment lookup failed
# clean        : score < NEEDS_REVIEW_MIN_SCORE and every enrichment lookup succeeded
MALICIOUS_MIN_SCORE = 30
NEEDS_REVIEW_MIN_SCORE = 15

# --- VirusTotal ------------------------------------------------------------------
# an indicator counts as malicious when VT malicious + suspicious engine detections reach this number
VT_DETECTIONS_MALICIOUS_THRESHOLD = 10

# --- Signal weights (points added per malicious indicator) ------------------------
WEIGHT_ATTACHMENT_VT = 50
WEIGHT_URL_VT = 40
WEIGHT_DOMAIN_VT = 35
WEIGHT_IP_VT = 15

# --- AbuseIPDB --------------------------------------------------------------------
# a header IP counts as abusive when its AbuseIPDB abuseConfidenceScore (0-100) reaches this number
ABUSEIPDB_SCORE_THRESHOLD = 75
WEIGHT_IP_ABUSEIPDB = 15

# the total score is capped at this value
MAX_SCORE = 100
