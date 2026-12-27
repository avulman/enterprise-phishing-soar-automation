# tests/test_hunt_listing_error.py
# If the hunt can't list the tenant's users, the Affected Users report must say so instead of reading as an all-clear.
import pytest

import hunting.similar_email_hunt as hunt

FORBIDDEN = (403, {"error": {"code": "Authorization_RequestDenied",
                             "message": "Insufficient privileges to complete the operation."}}, {})
THROTTLED = (429, {"error": {"code": "TooManyRequests"}}, {"Retry-After": "1"})


@pytest.fixture
def graph(monkeypatch):
    """Fake hunt._graph_get. Set .users to the response for /users; mailbox searches find nothing."""
    class FakeGraph:
        users = None

    fake = FakeGraph()

    def fake_graph_get(token, url, params=None, headers_extra=None, deadline=None):
        if "/users?" in url or url.endswith("/users"):
            return fake.users(url) if callable(fake.users) else fake.users
        return 200, {"value": []}, {}

    monkeypatch.setattr(hunt, "_graph_get", fake_graph_get)
    monkeypatch.setattr(hunt, "_sleep_backoff", lambda headers, deadline=None: None)
    monkeypatch.setenv("MAILBOX", "reports@example.test")
    return fake


def run_hunt():
    return hunt.hunt_similar_emails_orgwide(
        "token",
        original_subject="Invoice overdue",
        original_sender_email="attacker@phish.example",
        original_sender_ips=["203.0.113.10"],
        max_users=500,
        max_hits_total=250,
    )


def test_failed_user_listing_is_shown_in_the_report(graph):
    graph.users = FORBIDDEN

    text = hunt.format_affected_users(run_hunt())

    assert "User Listing Error    : Authorization_RequestDenied: Insufficient privileges" in text


def test_partial_user_listing_is_shown_in_the_report(graph):
    first_page = (200, {"value": [{"userPrincipalName": "a@example.test"}],
                        "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?page=2"}, {})
    graph.users = lambda url: first_page if url.endswith("/users") else THROTTLED

    result = run_hunt()

    assert result["targets_count"] == 1
    assert "User Listing Error    : throttled (429) after 3 retries; user list is incomplete" in hunt.format_affected_users(result)


def test_successful_user_listing_adds_no_error_line(graph):
    graph.users = (200, {"value": [{"userPrincipalName": "a@example.test"}]}, {})

    assert "User Listing Error" not in hunt.format_affected_users(run_hunt())
