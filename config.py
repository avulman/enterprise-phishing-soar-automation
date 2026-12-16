# config.py
# Single location for every scoring threshold and weight. Change values here, not in the modules that use them.

# --- Verdict tiers ---------------------------------------------------------------
# malicious    : score >= MALICIOUS_MIN_SCORE
# needs_review : score < MALICIOUS_MIN_SCORE and at least one enrichment lookup failed
# clean        : score < MALICIOUS_MIN_SCORE and every enrichment lookup succeeded
MALICIOUS_MIN_SCORE = 5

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
