# tests/test_enrichment_failures.py
# Fail-closed behavior: any enrichment error, timeout, 429 or missing key must yield needs_review, never clean.
import logging

import pytest

from analysis.scoring_engine import score_email
from enrichment.abuseipdb import abuseipdb_lookup
from enrichment.errors import EnrichmentError
from enrichment.virustotal import vt_lookup_domain, vt_lookup_file_hash, vt_lookup_ip, vt_lookup_url
from processors.domain_processor import process_domains
from processors.ip_processor import process_ips
from processors.url_processor import process_urls
from helpers import FAILURE_IDS, TRANSPORT_FAILURES, FakeResponse, abuse_body, respond, route, vt_body

VT_LOOKUPS = [
    ("url", vt_lookup_url, "http://phish.example/login"),
    ("domain", vt_lookup_domain, "phish.example"),
    ("ip", vt_lookup_ip, "203.0.113.10"),
    ("file_hash", vt_lookup_file_hash, "a" * 64),
]
VT_LOOKUP_IDS = [v[0] for v in VT_LOOKUPS]


# --- client level: every failure raises EnrichmentError naming the source and the reason ----------------------

@pytest.mark.parametrize("failure_id, handler, reason", TRANSPORT_FAILURES, ids=FAILURE_IDS)
@pytest.mark.parametrize("kind, lookup, value", VT_LOOKUPS, ids=VT_LOOKUP_IDS)
def test_virustotal_failures_raise(fake_get, kind, lookup, value, failure_id, handler, reason):
    fake_get(handler)
    with pytest.raises(EnrichmentError) as exc:
        lookup(value)
    assert exc.value.source == "virustotal"
    assert reason in exc.value.reason


@pytest.mark.parametrize("kind, lookup, value", VT_LOOKUPS, ids=VT_LOOKUP_IDS)
def test_virustotal_malformed_body_raises(fake_get, kind, lookup, value):
    fake_get(respond(FakeResponse(200, {"error": "unexpected shape"})))
    with pytest.raises(EnrichmentError, match="missing data.attributes"):
        lookup(value)


@pytest.mark.parametrize("kind, lookup, value", VT_LOOKUPS, ids=VT_LOOKUP_IDS)
def test_virustotal_missing_stats_raises(fake_get, kind, lookup, value):
    fake_get(respond(FakeResponse(200, {"data": {"attributes": {}}})))
    with pytest.raises(EnrichmentError, match="missing last_analysis_stats"):
        lookup(value)


@pytest.mark.parametrize("kind, lookup, value", VT_LOOKUPS, ids=VT_LOOKUP_IDS)
def test_virustotal_missing_key_raises_without_calling_api(fake_get, monkeypatch, kind, lookup, value):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY")
    calls = fake_get(respond(FakeResponse(200, vt_body())))
    with pytest.raises(EnrichmentError, match="VIRUSTOTAL_API_KEY is not set"):
        lookup(value)
    assert calls == []


@pytest.mark.parametrize("kind, lookup, value", VT_LOOKUPS, ids=VT_LOOKUP_IDS)
def test_virustotal_404_is_no_data_not_a_failure(fake_get, kind, lookup, value):
    fake_get(respond(FakeResponse(404)))
    assert lookup(value) is None


@pytest.mark.parametrize("failure_id, handler, reason", TRANSPORT_FAILURES, ids=FAILURE_IDS)
def test_abuseipdb_failures_raise(fake_get, failure_id, handler, reason):
    fake_get(handler)
    with pytest.raises(EnrichmentError) as exc:
        abuseipdb_lookup("203.0.113.10")
    assert exc.value.source == "abuseipdb"
    assert reason in exc.value.reason


def test_abuseipdb_malformed_body_raises(fake_get):
    fake_get(respond(FakeResponse(200, {"errors": []})))
    with pytest.raises(EnrichmentError, match="missing data"):
        abuseipdb_lookup("203.0.113.10")


def test_abuseipdb_missing_key_raises_without_calling_api(fake_get, monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY")
    calls = fake_get(respond(FakeResponse(200, abuse_body())))
    with pytest.raises(EnrichmentError, match="ABUSEIPDB_API_KEY is not set"):
        abuseipdb_lookup("203.0.113.10")
    assert calls == []


# --- end to end: processor -> scoring. A failed lookup is logged and the verdict is needs_review --------------

def _score_url(url="http://phish.example/login"):
    return score_email(url_vt_summaries=[process_urls(url)])


def _score_domain(domain="phish.example"):
    return score_email(domain_vt_summaries=[process_domains(domain)])


def _score_ip(ip="203.0.113.10"):
    return score_email(ip_rep_summaries=[process_ips(ip)])


@pytest.mark.parametrize("failure_id, handler, reason", TRANSPORT_FAILURES, ids=FAILURE_IDS)
@pytest.mark.parametrize("score_fn", [_score_url, _score_domain], ids=["url", "domain"])
def test_virustotal_failure_gives_needs_review(fake_get, caplog, score_fn, failure_id, handler, reason):
    fake_get(handler)
    with caplog.at_level(logging.WARNING, logger="enrichment"):
        verdict = score_fn()

    assert verdict["verdict"] == "needs_review"
    assert any("virustotal" in r and reason in r for r in verdict["reasons"])
    assert any("source=virustotal" in m and reason in m for m in caplog.messages)


@pytest.mark.parametrize("failure_id, handler, reason", TRANSPORT_FAILURES, ids=FAILURE_IDS)
def test_ip_virustotal_failure_gives_needs_review(fake_get, caplog, failure_id, handler, reason):
    fake_get(route(vt=handler, abuse=respond(FakeResponse(200, abuse_body(score=0)))))
    with caplog.at_level(logging.WARNING, logger="enrichment"):
        verdict = _score_ip()

    assert verdict["verdict"] == "needs_review"
    assert any("virustotal" in r and reason in r for r in verdict["reasons"])
    assert any("source=virustotal" in m and reason in m for m in caplog.messages)


@pytest.mark.parametrize("failure_id, handler, reason", TRANSPORT_FAILURES, ids=FAILURE_IDS)
def test_ip_abuseipdb_failure_gives_needs_review(fake_get, caplog, failure_id, handler, reason):
    fake_get(route(vt=respond(FakeResponse(200, vt_body(malicious=0))), abuse=handler))
    with caplog.at_level(logging.WARNING, logger="enrichment"):
        verdict = _score_ip()

    assert verdict["verdict"] == "needs_review"
    assert any("abuseipdb" in r and reason in r for r in verdict["reasons"])
    assert any("source=abuseipdb" in m and reason in m for m in caplog.messages)


@pytest.mark.parametrize("score_fn", [_score_url, _score_domain, _score_ip], ids=["url", "domain", "ip"])
def test_missing_virustotal_key_gives_needs_review(fake_get, monkeypatch, score_fn):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY")
    fake_get(route(vt=respond(FakeResponse(200, vt_body())), abuse=respond(FakeResponse(200, abuse_body()))))
    verdict = score_fn()
    assert verdict["verdict"] == "needs_review"
    assert any("VIRUSTOTAL_API_KEY is not set" in r for r in verdict["reasons"])


def test_missing_abuseipdb_key_gives_needs_review(fake_get, monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY")
    fake_get(route(vt=respond(FakeResponse(200, vt_body()))))
    verdict = _score_ip()
    assert verdict["verdict"] == "needs_review"
    assert any("ABUSEIPDB_API_KEY is not set" in r for r in verdict["reasons"])


def test_failed_lookup_is_marked_error_in_output(fake_get):
    fake_get(route(vt=respond(FakeResponse(429)), abuse=respond(FakeResponse(429))))
    summary = process_ips("203.0.113.10")
    assert summary["pretty"]["vt_tier"] == "ERROR"
    assert summary["pretty"]["abuse_failed"] is True
    assert {e["source"] for e in summary["errors"]} == {"virustotal", "abuseipdb"}


def test_virustotal_404_alone_stays_clean(fake_get):
    fake_get(respond(FakeResponse(404)))
    assert _score_url()["verdict"] == "clean"


def test_malicious_evidence_wins_over_a_failure(fake_get):
    fake_get(respond(FakeResponse(200, vt_body(malicious=16))))
    bad_domain = process_domains("phish.example")
    fake_get(respond(FakeResponse(429)))
    failed_url = process_urls("http://phish.example/login")

    verdict = score_email(url_vt_summaries=[failed_url], domain_vt_summaries=[bad_domain])
    assert verdict["verdict"] == "malicious"
    assert any("lookup failed" in r for r in verdict["reasons"])


def test_unexpected_processor_crash_is_recorded_not_dropped():
    import main

    summary = main._failed_summary("url", "http://phish.example/login", "url_processor", ValueError("boom"))
    verdict = score_email(url_vt_summaries=[summary])
    assert verdict["verdict"] == "needs_review"
    assert any("url_processor" in r and "boom" in r for r in verdict["reasons"])
