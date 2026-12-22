# tests/test_graph_token_refresh.py
# Graph tokens expire after about an hour. The worker must keep getting valid tokens instead of reusing the first one.
import json
import time

import pytest
import requests

import auth.graph_auth as graph_auth


class _MsalResponse:
    def __init__(self, body):
        self.status_code = 200
        self.text = json.dumps(body)
        self.headers = {"Content-Type": "application/json"}

    def json(self):
        return json.loads(self.text)

    def raise_for_status(self):
        pass


@pytest.fixture
def msal_endpoints(monkeypatch):
    """Run the real MSAL library against faked Entra ID endpoints; returns the list of tokens issued."""
    monkeypatch.setattr(graph_auth, "TENANT_ID", "00000000-0000-0000-0000-000000000000")
    monkeypatch.setattr(graph_auth, "CLIENT_ID", "test-client")
    monkeypatch.setattr(graph_auth, "CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(graph_auth, "_app", None)

    issued = []
    base = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000"

    def fake_get(self, url, **kwargs):
        if "openid-configuration" in url:
            return _MsalResponse({
                "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
                "token_endpoint": f"{base}/oauth2/v2.0/token",
                "issuer": f"{base}/v2.0",
            })
        raise AssertionError(f"unexpected GET {url}")

    def fake_post(self, url, **kwargs):
        assert url.endswith("/oauth2/v2.0/token"), url
        issued.append(f"graph-token-{len(issued) + 1}")
        return _MsalResponse({"access_token": issued[-1], "token_type": "Bearer", "expires_in": 3600})

    monkeypatch.setattr(requests.Session, "get", fake_get)
    monkeypatch.setattr(requests.Session, "post", fake_post)
    return issued


def test_token_is_reused_while_valid(msal_endpoints):
    first = graph_auth.get_access_token()
    second = graph_auth.get_access_token()

    assert first == second == "graph-token-1"
    assert msal_endpoints == ["graph-token-1"]  # one request to the token endpoint, then the cache


def test_new_token_is_requested_after_expiry(msal_endpoints, monkeypatch):
    assert graph_auth.get_access_token() == "graph-token-1"

    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 2 * 3600)  # two hours later

    assert graph_auth.get_access_token() == "graph-token-2"
    assert msal_endpoints == ["graph-token-1", "graph-token-2"]


class _StopWorker(BaseException):
    """Escapes main()'s infinite loop (its `except Exception` does not catch BaseException)."""


def test_worker_gets_a_fresh_token_every_poll_cycle(monkeypatch):
    import logging

    import config
    import main

    for name in config.REQUIRED_ENV_VARS:
        monkeypatch.setenv(name, "value")
    monkeypatch.setattr(config, "load_dotenv", lambda *a, **k: None)
    monkeypatch.setattr(logging.Formatter, "converter", logging.Formatter.converter)

    tokens = iter(f"token-{i}" for i in range(1, 100))
    monkeypatch.setattr(main, "get_access_token", lambda: next(tokens))
    monkeypatch.setattr(main, "load_ticket_map", lambda: {})

    used = []
    monkeypatch.setattr(main, "list_messages_in_folder", lambda token, mailbox, folder: used.append(token) or [])

    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) >= 3:  # an idle cycle sleeps once: stop after 3 cycles
            raise _StopWorker()

    monkeypatch.setattr(main.time, "sleep", fake_sleep)

    with pytest.raises(_StopWorker):
        main.main()

    # token-1 is the startup check; each poll cycle then asks for its own token
    assert used == ["token-2", "token-3", "token-4"]
