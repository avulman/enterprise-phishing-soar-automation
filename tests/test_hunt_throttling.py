# tests/test_hunt_throttling.py
# When Graph keeps throttling (HTTP 429), the org-wide hunt must give up after a few retries and still finish.
import pytest

import hunting.similar_email_hunt as hunt

MAX = hunt.MAX_THROTTLE_RETRIES
RUNAWAY = 50  # far above the cap: more calls than this means retries are unbounded


@pytest.fixture
def graph(monkeypatch):
    """Fake hunt._graph_get. Set .responses to a function(url, call_number) -> (status, json, headers)."""
    class FakeGraph:
        calls = []
        sleeps = []
        responses = None

    fake = FakeGraph()

    def fake_graph_get(token, url, params=None, headers_extra=None, deadline=None):
        fake.calls.append(url)
        if len(fake.calls) > RUNAWAY:
            raise AssertionError("Graph request retried without limit")
        return fake.responses(url, len(fake.calls))

    monkeypatch.setattr(hunt, "_graph_get", fake_graph_get)
    monkeypatch.setattr(hunt, "_sleep_backoff", lambda headers, deadline=None: fake.sleeps.append(headers))
    monkeypatch.setenv("MAILBOX", "reports@example.test")
    return fake


THROTTLED = (429, {"error": {"code": "TooManyRequests"}}, {"Retry-After": "1"})


def test_mailbox_search_gives_up_after_max_retries(graph):
    graph.responses = lambda url, n: THROTTLED
    with pytest.raises(RuntimeError, match=r"throttled \(429\) after 3 retries"):
        hunt._search_mailbox_candidates_aqs("token", "user@example.test", 'subject:"x"')
    assert len(graph.calls) == MAX + 1
    assert len(graph.sleeps) == MAX


def test_header_fetch_gives_up_after_max_retries(graph):
    graph.responses = lambda url, n: THROTTLED
    assert hunt._fetch_headers_for_message("token", "user@example.test", "msg-1") is None
    assert len(graph.calls) == MAX + 1


def test_user_listing_stops_after_max_retries_and_keeps_users_found(graph):
    first_page = (200, {"value": [{"userPrincipalName": "a@example.test"}, {"userPrincipalName": "b@example.test"}],
                        "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?page=2"}, {})
    graph.responses = lambda url, n: first_page if n == 1 else THROTTLED

    upns, diag = hunt.list_users_upns("token", max_users=500)

    assert upns == ["a@example.test", "b@example.test"]
    assert "after 3 retries" in diag["error"]
    assert len(graph.calls) == 1 + MAX + 1


def test_throttling_that_clears_is_still_retried(graph):
    ok = (200, {"value": [{"id": "msg-1", "subject": "x"}]}, {})
    graph.responses = lambda url, n: THROTTLED if n <= MAX else ok
    assert hunt._search_mailbox_candidates_aqs("token", "user@example.test", 'subject:"x"') == [{"id": "msg-1", "subject": "x"}]


def test_hunt_finishes_and_reports_throttled_mailboxes(graph):
    users = (200, {"value": [{"userPrincipalName": "a@example.test"}, {"userPrincipalName": "b@example.test"}]}, {})
    graph.responses = lambda url, n: users if url.endswith("/users") else THROTTLED

    result = hunt.hunt_similar_emails_orgwide(
        "token",
        original_subject="Invoice overdue",
        original_sender_email="attacker@phish.example",
        original_sender_ips=["203.0.113.10"],
        max_users=500,
        max_hits_total=250,
    )

    assert result["matches"] == []
    assert sorted(e["mailbox"] for e in result["errors"]) == ["a@example.test", "b@example.test"]
    assert all("after 3 retries" in e["error"] for e in result["errors"])
    assert "Hunt Errors" in hunt.format_affected_users(result)
