# tests/test_scoring.py
# Verdict tiers and signal weights, including AbuseIPDB weighting.
import pytest

import config
from analysis.scoring_engine import score_email
from processors.ip_processor import process_ips
from helpers import FakeResponse, abuse_body, respond, route, vt_body


def _stats(reported):
    return {"malicious": reported, "suspicious": 0, "harmless": 60, "undetected": 20}


def _url(reported):
    return {"url": "http://phish.example/login", "stats": _stats(reported), "errors": []}


def _domain(reported):
    return {"domain": "phish.example", "stats": _stats(reported), "errors": []}


def _ip(vt_reported=0, abuse_score=None, ip="203.0.113.10"):
    abuse = {} if abuse_score is None else {"abuseConfidenceScore": abuse_score}
    return {"ip": ip, "virustotal": _stats(vt_reported), "abuseipdb": abuse, "errors": []}


def _attachment(verdict):
    return {"filename": "invoice.pdf", "verdict": verdict, "errors": []}


FAILED = {"source": "virustotal", "indicator": "url:http://phish.example/login", "reason": "rate limited (HTTP 429)"}


# --- tiers -------------------------------------------------------------------------------------------------

def test_no_indicators_is_clean():
    assert score_email() == {"score": 0, "verdict": "clean", "reasons": []}


def test_all_lookups_succeeded_with_no_detections_is_clean():
    verdict = score_email(
        att_results=[_attachment("CLEAN")],
        url_vt_summaries=[_url(0)],
        domain_vt_summaries=[_domain(3)],
        ip_rep_summaries=[_ip(vt_reported=1, abuse_score=10)],
    )
    assert verdict["verdict"] == "clean"
    assert verdict["score"] == 0


def test_failed_lookup_without_malicious_evidence_is_needs_review():
    summary = dict(_url(0), errors=[FAILED])
    verdict = score_email(url_vt_summaries=[summary])
    assert verdict["verdict"] == "needs_review"
    assert verdict["reasons"] == [
        "needs review: virustotal lookup failed for url:http://phish.example/login: rate limited (HTTP 429)"
    ]


@pytest.mark.parametrize(
    "kwargs, expected_score, expected_verdict",
    [
        ({"att_results": [_attachment("MALICIOUS")]}, config.WEIGHT_ATTACHMENT_VT, "malicious"),
        ({"url_vt_summaries": [_url(10)]}, config.WEIGHT_URL_VT, "malicious"),
        ({"domain_vt_summaries": [_domain(10)]}, config.WEIGHT_DOMAIN_VT, "malicious"),
        ({"ip_rep_summaries": [_ip(vt_reported=10)]}, config.WEIGHT_IP_VT, "needs_review"),
        ({"ip_rep_summaries": [_ip(abuse_score=config.ABUSEIPDB_SCORE_THRESHOLD)]}, config.WEIGHT_IP_ABUSEIPDB, "needs_review"),
    ],
    ids=["attachment", "url", "domain", "ip_virustotal", "ip_abuseipdb"],
)
def test_each_signal_alone(kwargs, expected_score, expected_verdict):
    # attachment, URL and domain hits are strong evidence; a single IP-reputation hit only warrants review
    verdict = score_email(**kwargs)
    assert verdict["score"] == expected_score
    assert verdict["verdict"] == expected_verdict
    assert len(verdict["reasons"]) == 1


def test_band_thresholds_are_documented_values():
    assert config.MALICIOUS_MIN_SCORE == 30
    assert config.NEEDS_REVIEW_MIN_SCORE == 15


@pytest.mark.parametrize(
    "score, failed, expected",
    [
        (0, False, "clean"),
        (14, False, "clean"),
        (15, False, "needs_review"),
        (29, False, "needs_review"),
        (30, False, "malicious"),
        (100, False, "malicious"),
        (0, True, "needs_review"),
        (15, True, "needs_review"),
        (30, True, "malicious"),
    ],
)
def test_score_bands(score, failed, expected):
    from analysis.scoring_engine import _finalize_verdict

    assert _finalize_verdict(score, [], enrichment_failed=failed)["verdict"] == expected


def test_two_weak_ip_signals_corroborate_to_malicious():
    verdict = score_email(ip_rep_summaries=[_ip(vt_reported=12, ip="203.0.113.10"), _ip(vt_reported=12, ip="203.0.113.11")])
    assert verdict["score"] == 30
    assert verdict["verdict"] == "malicious"


@pytest.mark.parametrize("reported, verdict", [(9, "clean"), (10, "malicious")])
def test_virustotal_detection_threshold_boundary(reported, verdict):
    assert config.VT_DETECTIONS_MALICIOUS_THRESHOLD == 10
    assert score_email(domain_vt_summaries=[_domain(reported)])["verdict"] == verdict


def test_score_is_sum_of_weights_and_capped():
    two = score_email(url_vt_summaries=[_url(20)], domain_vt_summaries=[_domain(20)])
    assert two["score"] == config.WEIGHT_URL_VT + config.WEIGHT_DOMAIN_VT

    many = score_email(url_vt_summaries=[_url(20)] * 5)
    assert many["score"] == config.MAX_SCORE


def test_verdict_has_no_confidence_field():
    for verdict in (score_email(), score_email(url_vt_summaries=[_url(20)]),
                    score_email(url_vt_summaries=[dict(_url(0), errors=[FAILED])])):
        assert "confidence" not in verdict


# --- AbuseIPDB weighting ----------------------------------------------------------------------------------

def test_abuseipdb_weight_and_threshold_are_documented_values():
    assert config.ABUSEIPDB_SCORE_THRESHOLD == 75
    assert config.WEIGHT_IP_ABUSEIPDB == 15


@pytest.mark.parametrize(
    "abuse_score, expected_score",
    [(0, 0), (74, 0), (75, 15), (90, 15), (100, 15), (None, 0), ("not-a-number", 0)],
)
def test_abuseipdb_threshold(abuse_score, expected_score):
    verdict = score_email(ip_rep_summaries=[_ip(abuse_score=abuse_score)])
    assert verdict["score"] == expected_score
    assert verdict["verdict"] == ("needs_review" if expected_score else "clean")


def test_abuseipdb_reason_names_score_and_ip():
    verdict = score_email(ip_rep_summaries=[_ip(abuse_score=90)])
    assert verdict["reasons"] == ["+15: IP AbuseIPDB confidence=90 (>=75) (203.0.113.10)"]


def test_abuseipdb_and_virustotal_add_up_for_the_same_ip():
    verdict = score_email(ip_rep_summaries=[_ip(vt_reported=12, abuse_score=90)])
    assert verdict["score"] == config.WEIGHT_IP_VT + config.WEIGHT_IP_ABUSEIPDB == 30
    assert verdict["verdict"] == "malicious"
    assert len(verdict["reasons"]) == 2


def test_abuseipdb_signal_end_to_end_from_processor(fake_get):
    fake_get(route(vt=respond(FakeResponse(200, vt_body(malicious=0))),
                   abuse=respond(FakeResponse(200, abuse_body(score=88, reports=40)))))
    verdict = score_email(ip_rep_summaries=[process_ips("203.0.113.10")])
    assert verdict["verdict"] == "needs_review"
    assert verdict["score"] == 15
