# tests/test_hunt_listing_error.py
# If the hunt can't list the tenant's users, the Affected Users report must say so instead of reading as an all-clear.
import pytest
import requests

import hunting.similar_email_hunt as hunt

FORBIDDEN = (403, {"error": {"code": "Authorization_RequestDenied",
                             "message": "Insufficient privileges to complete the operation."}}, {})
THROTTLED = (429, {"error": {"code": "TooManyRequests"}}, {"Retry-After": "1"})


@pytest.fixture
def graph(monkeypatch):
    """Fake hunt._graph_get. Set .users to the response for /users (or a function of the URL that may raise);
    mailbox searches find nothing."""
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

    assert "User Listing Error    : HTTP 403: Authorization_RequestDenied: Insufficient privileges" in text
    assert "Affected Users: unknown (hunt results incomplete)" in text
    assert "Affected Users: none" not in text


def test_partial_user_listing_is_shown_in_the_report(graph):
    first_page = (200, {"value": [{"userPrincipalName": "a@example.test"}],
                        "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?page=2"}, {})
    graph.users = lambda url: first_page if url.endswith("/users") else THROTTLED

    result = run_hunt()

    assert result["targets_count"] == 1
    assert "User Listing Error    : throttled (429) after 3 retries; user list is incomplete" in hunt.format_affected_users(result)


def test_successful_user_listing_adds_no_error_line(graph):
    graph.users = (200, {"value": [{"userPrincipalName": "a@example.test"}]}, {})

    text = hunt.format_affected_users(run_hunt())

    assert "User Listing Error" not in text
    assert "Affected Users: none" in text


FIRST_PAGE = (200, {"value": [{"userPrincipalName": "a@example.test"}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?page=2"}, {})


@pytest.mark.parametrize("failure", [requests.ConnectionError("connection reset"), requests.ReadTimeout("read timed out")])
def test_request_failure_while_listing_is_reported_and_keeps_users_found(graph, failure):
    def users(url):
        if url.endswith("/users"):
            return FIRST_PAGE
        raise failure

    graph.users = users

    result = run_hunt()  # must not raise: an exception here would stop the ticket from being created

    assert result["targets_count"] == 1
    assert f"request failed ({type(failure).__name__}); user list is incomplete" in hunt.format_affected_users(result)


def test_server_error_after_first_page_keeps_users_found(graph):
    graph.users = lambda url: FIRST_PAGE if url.endswith("/users") else (503, {"error": {"code": "ServiceUnavailable"}}, {})

    result = run_hunt()

    assert result["targets_count"] == 1
    assert "User Listing Error    : HTTP 503: ServiceUnavailable" in hunt.format_affected_users(result)


@pytest.mark.parametrize("body", [
    {"raw": "<html>gateway error</html>"},  # what _graph_get returns when a 200 body is not JSON
    {"unexpected": True},                    # JSON without a user list
    [{"userPrincipalName": "a@example.test"}],  # a JSON array instead of an object
    {"value": "not a list"},
])
def test_malformed_200_response_is_reported(graph, body):
    graph.users = (200, body, {})

    text = hunt.format_affected_users(run_hunt())

    assert "User Listing Error    : HTTP 200 without a user list in the response" in text
    assert "Affected Users: unknown" in text


def test_long_error_body_is_truncated_in_the_report(graph):
    graph.users = (502, {"raw": "x" * 8000}, {})

    line = next(l for l in hunt.format_affected_users(run_hunt()).splitlines() if l.startswith("User Listing Error"))

    assert len(line) < 400


@pytest.mark.parametrize("record", [
    {"userPrincipalName": 5},     # not a string
    {"userPrincipalName": None},
    {},                           # no userPrincipalName at all
    None,                         # not an object
    {"userPrincipalName": "no-at-sign"},
])
def test_malformed_user_record_is_reported_and_other_users_are_kept(graph, record):
    graph.users = (200, {"value": [record, {"userPrincipalName": "a@example.test"}]}, {})

    result = run_hunt()  # must not raise

    assert result["targets_count"] == 1
    text = hunt.format_affected_users(result)
    assert "User Listing Error    : 1 user record(s) without a usable userPrincipalName" in text
    assert "Affected Users: unknown (hunt results incomplete)" in text


def test_listing_with_only_malformed_records_is_not_reported_as_succeeded(graph):
    graph.users = (200, {"value": [{"userPrincipalName": 5}, None]}, {})

    diag = run_hunt()["enumeration_diag"]

    assert "2 user record(s) without a usable userPrincipalName" in diag["error"]
    assert "enumeration_succeeded_but_empty" not in diag["notes"]
