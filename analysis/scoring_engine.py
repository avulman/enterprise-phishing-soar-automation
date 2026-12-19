# analysis/scoring_engine.py
from typing import List, Dict, Any, Optional

from config import (
    ABUSEIPDB_SCORE_THRESHOLD,
    MALICIOUS_MIN_SCORE,
    NEEDS_REVIEW_MIN_SCORE,
    MAX_SCORE,
    VT_DETECTIONS_MALICIOUS_THRESHOLD,
    WEIGHT_ATTACHMENT_VT,
    WEIGHT_URL_VT,
    WEIGHT_DOMAIN_VT,
    WEIGHT_IP_VT,
    WEIGHT_IP_ABUSEIPDB,
)

VERDICT_MALICIOUS = "malicious"
VERDICT_NEEDS_REVIEW = "needs_review"
VERDICT_CLEAN = "clean"


# convert score to an int and clamp it into a min/max range of [0, MAX_SCORE]
def _clamp_score(score: int) -> int:
    try:
        s = int(score)
    except Exception:
        s = 0
    return max(0, min(s, MAX_SCORE))

# convert a numeric score and reasons into a final verdict object (tiers are defined in config.py)
# fail closed: if any enrichment lookup failed, the email can never be "clean" (malicious evidence still wins)
def _finalize_verdict(score: int, reasons: List[str], enrichment_failed: bool) -> Dict[str, Any]:
    score = _clamp_score(score)

    if score >= MALICIOUS_MIN_SCORE:
        verdict = VERDICT_MALICIOUS
    elif score >= NEEDS_REVIEW_MIN_SCORE or enrichment_failed:
        verdict = VERDICT_NEEDS_REVIEW
    else:
        verdict = VERDICT_CLEAN

    return {
        "score": score,
        "verdict": verdict,
        "reasons": reasons or [],
    }


# return VirusTotal detection count = malicious + suspicious from VT stats dict (safe against bad input)
def _vt_reported_from_stats(stats: Any) -> int:
    if not isinstance(stats, dict):
        return 0
    try:
        mal = int(stats.get("malicious", 0) or 0)
        sus = int(stats.get("suspicious", 0) or 0)
        return mal + sus
    except Exception:
        return 0


# return an AbuseIPDB abuseConfidenceScore as an int (0 when missing or malformed)
def _abuse_confidence(value: Any) -> int:
    try:
        return int(value or 0)
    except Exception:
        return 0


# extract VirusTotal detection count from a summary object
def _vt_reported_from_summary(obj: Dict[str, Any]) -> int:
    return _vt_reported_from_stats((obj or {}).get("stats"))


# score an email using enrichment results (attachments/URLs/domains/IPs) and return verdict+reasons
def score_email(
    att_results: Optional[List[Dict[str, Any]]] = None,
    url_vt_summaries: Optional[List[Dict[str, Any]]] = None,
    domain_vt_summaries: Optional[List[Dict[str, Any]]] = None,
    ip_rep_summaries: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    att_results = att_results or []
    url_vt_summaries = url_vt_summaries or []
    domain_vt_summaries = domain_vt_summaries or []
    ip_rep_summaries = ip_rep_summaries or []

    score = 0
    reasons: List[str] = []
    threshold = VT_DETECTIONS_MALICIOUS_THRESHOLD

    # attachment scoring
    for a in att_results:
        verdict = (a.get("verdict") or "").upper().strip()
        if verdict == "MALICIOUS":
            score += WEIGHT_ATTACHMENT_VT
            reasons.append(f"+{WEIGHT_ATTACHMENT_VT}: Attachment VT detections >= {threshold} ({a.get('filename') or '(attachment)'})")

    # URL scoring
    for u in url_vt_summaries:
        url_val = u.get("url") or "(url)"
        reported = _vt_reported_from_summary(u)

        if reported >= threshold:
            score += WEIGHT_URL_VT
            reasons.append(f"+{WEIGHT_URL_VT}: URL VT detections={reported} (>={threshold}) ({url_val})")

    # domain scoring
    for d in domain_vt_summaries:
        dom_val = d.get("domain") or "(domain)"
        reported = _vt_reported_from_summary(d)

        if reported >= threshold:
            score += WEIGHT_DOMAIN_VT
            reasons.append(f"+{WEIGHT_DOMAIN_VT}: Domain VT detections={reported} (>={threshold}) ({dom_val})")

    # IP scoring
    for ipr in ip_rep_summaries:
        try:
            ip = (ipr.get("ip") or "").strip()
            vt_stats = ipr.get("virustotal")
            reported = _vt_reported_from_stats(vt_stats)

            if ip and reported >= threshold:
                score += WEIGHT_IP_VT
                reasons.append(f"+{WEIGHT_IP_VT}: IP VT detections={reported} (>={threshold}) ({ip})")

            # AbuseIPDB is a separate signal for the same IP (both can apply)
            abuse_score = _abuse_confidence((ipr.get("abuseipdb") or {}).get("abuseConfidenceScore"))
            if ip and abuse_score >= ABUSEIPDB_SCORE_THRESHOLD:
                score += WEIGHT_IP_ABUSEIPDB
                reasons.append(
                    f"+{WEIGHT_IP_ABUSEIPDB}: IP AbuseIPDB confidence={abuse_score} (>={ABUSEIPDB_SCORE_THRESHOLD}) ({ip})"
                )
        except Exception:
            continue

    # enrichment failures: every failed lookup is listed so the analyst sees which source failed and why
    failures = _collect_failures(att_results, url_vt_summaries, domain_vt_summaries, ip_rep_summaries)
    for f in failures:
        reasons.append(
            f"needs review: {f.get('source') or 'unknown'} lookup failed for "
            f"{f.get('indicator') or '(indicator)'}: {f.get('reason') or 'unknown error'}"
        )

    # convert score + reasons into final verdict object
    return _finalize_verdict(score, reasons, enrichment_failed=bool(failures))


# gather the "errors" entries recorded by the processors across all enrichment summaries
def _collect_failures(*summary_groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    failures: List[Dict[str, Any]] = []
    for group in summary_groups:
        for summary in group:
            for err in (summary or {}).get("errors") or []:
                if isinstance(err, dict):
                    failures.append(err)
                else:
                    failures.append({"reason": str(err)})
    return failures
