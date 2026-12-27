# tests/test_hunt_mailbox_failures.py
# A failed request inside one mailbox must not throw away matches that mailbox already produced,
# and a mailbox search that fails must be reported instead of reading as "no results".
import pytest
import requests

import hunting.similar_email_hunt as hunt

SUBJECT = "Invoice overdue"
SENDER = "attacker@phish.example"
PHISH = {"id": "msg-1", "subject": SUBJECT, "from": {"emailAddress": {"address": SENDER}}}
FORBIDDEN = (403, {"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}}, {})


@pytest.fixture
def graph(monkeypatch):
    """Fake hunt._graph_get for one mailbox, a@example.test. Set .subject, .sender and .headers to a response
    tuple or an exception to raise; by default the subject search finds the phish and the rest succeed."""
    class FakeGraph:
        subject = (200, {"value": [PHISH]}, {})
        sender = (200, {"value": []}, {})
        headers = (200, {"id": "msg-1", "internetMessageHeaders": []}, {})
        calls = []

    fake = FakeGraph()

    def fake_graph_get(token, url, params=None, headers_extra=None, deadline=None):
        if url.endswith("/users"):
            return 200, {"value": [{"userPrincipalName": "a@example.test"}]}, {}
        query = (params or {}).get("$search", "")
        kind = "headers" if "/messages/" in url else ("sender" if "from:" in query else "subject")
        fake.calls.append(kind)
        outcome = getattr(fake, kind)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(hunt, "_graph_get", fake_graph_get)
    monkeypatch.setattr(hunt, "_sleep_backoff", lambda headers, deadline=None: None)
    monkeypatch.setenv("MAILBOX", "reports@example.test")
    return fake


def run_hunt():
    return hunt.hunt_similar_emails_orgwide(
        "token",
        original_subject=SUBJECT,
        original_sender_email=SENDER,
        original_sender_ips=["203.0.113.10"],
        max_users=500,
        max_hits_total=250,
        timeout_seconds=600,  # plenty of budget left: these failures are not hunt timeouts
    )


@pytest.mark.parametrize("failure", [requests.ConnectionError("connection reset"), requests.ReadTimeout("read timed out")])
def test_sender_search_failure_keeps_the_subject_match(graph, failure):
    graph.sender = failure

    result = run_hunt()

    assert [m["message_id"] for m in result["matches"]] == ["msg-1"]
    assert result["timed_out"] is False
    assert result["mailboxes_searched"] == 0  # the mailbox was only partly searched
    assert [e["error"] for e in result["errors"]] == [f"sender search failed: {failure}"]


def test_header_fetch_failure_keeps_the_match_without_ip_correlation(graph):
    graph.headers = requests.ReadTimeout("read timed out")

    result = run_hunt()

    assert [m["message_id"] for m in result["matches"]] == ["msg-1"]
    assert result["matches"][0]["sender_ip_matches"] == []
    assert result["mailboxes_searched"] == 1  # both searches finished
    assert "header fetch failed" in result["errors"][0]["error"]


def test_header_fetch_failure_skips_header_fetches_for_the_rest_of_the_mailbox(graph):
    graph.subject = (200, {"value": [PHISH, dict(PHISH, id="msg-2")]}, {})
    graph.headers = requests.ConnectionError("connection reset")

    result = run_hunt()

    assert sorted(m["message_id"] for m in result["matches"]) == ["msg-1", "msg-2"]
    assert graph.calls.count("headers") == 1
    assert len(result["errors"]) == 1


def test_refused_mailbox_search_is_reported_not_treated_as_no_results(graph):
    graph.subject = FORBIDDEN

    result = run_hunt()

    assert result["matches"] == []
    assert result["mailboxes_searched"] == 0
    assert [e["error"] for e in result["errors"]] == ["subject search failed: HTTP 403: ErrorAccessDenied: Access is denied."]
    assert graph.calls == ["subject"]  # the mailbox is given up after its first failed search
    text = hunt.format_affected_users(result)
    assert "Affected Users: unknown (hunt results incomplete)" in text
    assert "Affected Users: none" not in text


@pytest.mark.parametrize("failure", [
    (400, {"error": {"code": "BadRequest", "message": "Syntax error in the search query."}}, {}),  # query-specific
    requests.ConnectionError("connection reset"),
])
def test_subject_search_failure_still_runs_the_sender_search(graph, failure):
    graph.subject = failure
    graph.sender = (200, {"value": [PHISH]}, {})

    result = run_hunt()

    assert graph.calls[:2] == ["subject", "sender"]
    assert [m["match_type"] for m in result["matches"]] == ["sender_exact"]
    assert result["mailboxes_searched"] == 0  # the subject search did not complete
    assert result["errors"][0]["error"].startswith("subject search failed: ")


@pytest.mark.parametrize("status", [401, 403, 404])
def test_mailbox_wide_failure_skips_the_sender_search(graph, status):
    graph.subject = (status, {"error": {"code": "Denied"}}, {})
    graph.sender = (200, {"value": [PHISH]}, {})

    result = run_hunt()

    assert graph.calls == ["subject"]
    assert len(result["errors"]) == 1
