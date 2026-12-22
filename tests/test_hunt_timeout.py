# tests/test_hunt_timeout.py
# A slow or throttling tenant must not hold the worker in one hunt: the hunt stops at its time budget and
# reports what it found so far. Time is simulated with a fake clock, so these tests run instantly.
import types

import pytest

import hunting.similar_email_hunt as hunt

SUBJECT = "Invoice overdue"
SENDER = "attacker@phish.example"


@pytest.fixture
def tenant(monkeypatch):
    """Fake Graph tenant on a fake clock. Each Graph request takes .request_seconds of simulated time."""
    class Tenant:
        clock = 0.0
        request_seconds = 1.0
        mailboxes = []          # UPNs returned by /users
        user_pages = None       # optional function(call_number) -> (status, json, headers) for /users
        phish_in = set()        # mailboxes holding a copy of the phish
        throttle_searches = False
        calls = 0

    t = Tenant()

    def fake_graph_get(token, url, params=None, headers_extra=None):
        t.calls += 1
        if t.calls > 10_000:
            raise AssertionError("hunt never stopped")
        t.clock += t.request_seconds
        if "/users?" in url or url.endswith("/users"):
            if t.user_pages:
                return t.user_pages(t.calls)
            return 200, {"value": [{"userPrincipalName": m} for m in t.mailboxes]}, {}
        mbx = url.split("/users/")[1].split("/")[0].replace("%40", "@")
        if "/messages/" in url:  # header fetch
            return 200, {"id": "m", "internetMessageHeaders": []}, {}
        if t.throttle_searches:
            return 429, {"error": {"code": "TooManyRequests"}}, {"Retry-After": "30"}
        if mbx in t.phish_in:
            return 200, {"value": [{"id": f"msg-{mbx}", "subject": SUBJECT,
                                    "from": {"emailAddress": {"address": SENDER}}}]}, {}
        return 200, {"value": []}, {}

    def fake_sleep(seconds):
        assert seconds >= 0
        t.clock += seconds

    monkeypatch.setattr(hunt, "_graph_get", fake_graph_get)
    monkeypatch.setattr(hunt, "time", types.SimpleNamespace(monotonic=lambda: t.clock, sleep=fake_sleep))
    monkeypatch.setenv("MAILBOX", "reports@example.test")
    return t


def run_hunt(timeout_seconds):
    return hunt.hunt_similar_emails_orgwide(
        "token",
        original_subject=SUBJECT,
        original_sender_email=SENDER,
        original_sender_ips=["203.0.113.10"],
        max_users=500,
        max_hits_total=250,
        timeout_seconds=timeout_seconds,
    )


def test_slow_tenant_hunt_stops_at_its_time_budget_and_keeps_matches(tenant):
    tenant.mailboxes = [f"user{i:03d}@example.test" for i in range(500)]
    tenant.phish_in = {"user000@example.test", "user001@example.test"}
    tenant.request_seconds = 15  # every request runs to the request timeout

    result = run_hunt(timeout_seconds=300)

    assert result["timed_out"] is True
    assert tenant.clock <= 300 + tenant.request_seconds  # overruns the budget by at most one request
    assert 0 < result["mailboxes_searched"] < 500
    assert sorted(m["mailbox"] for m in result["matches"]) == ["user000@example.test", "user001@example.test"]
    text = hunt.format_affected_users(result)
    assert "Hunt Timed Out" in text
    assert f"{result['mailboxes_searched']} of 500 mailboxes searched" in text


def test_throttle_backoff_never_sleeps_past_the_deadline(tenant):
    tenant.mailboxes = [f"user{i:03d}@example.test" for i in range(500)]
    tenant.throttle_searches = True  # every search answers 429 with Retry-After: 30

    result = run_hunt(timeout_seconds=100)

    assert result["timed_out"] is True
    assert tenant.clock <= 100 + tenant.request_seconds


def test_timeout_while_listing_users_still_returns_a_report(tenant):
    next_page = {"value": [{"userPrincipalName": "a@example.test"}],
                 "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?page=next"}
    tenant.user_pages = lambda n: (200, next_page, {})  # paging never ends
    tenant.request_seconds = 10

    result = run_hunt(timeout_seconds=60)

    assert result["timed_out"] is True
    assert "timed out while listing users" in result["enumeration_diag"]["error"]
    assert tenant.clock <= 60 + tenant.request_seconds


def test_header_fetch_at_the_deadline_keeps_the_match(tenant):
    tenant.mailboxes = ["a@example.test"]
    tenant.phish_in = {"a@example.test"}
    tenant.request_seconds = 10  # /users, subject search, sender search: deadline passes before the header fetch

    result = run_hunt(timeout_seconds=30)

    assert result["timed_out"] is True
    assert [m["mailbox"] for m in result["matches"]] == ["a@example.test"]
    assert result["matches"][0]["sender_ip_matches"] == []
    assert result["mailboxes_searched"] == 1


def test_hunt_within_budget_is_unchanged(tenant):
    tenant.mailboxes = [f"user{i}@example.test" for i in range(5)]
    tenant.phish_in = {"user3@example.test"}

    result = run_hunt(timeout_seconds=600)

    assert result["timed_out"] is False
    assert result["mailboxes_searched"] == 5
    assert [m["mailbox"] for m in result["matches"]] == ["user3@example.test"]
    assert "Hunt Timed Out" not in hunt.format_affected_users(result)
