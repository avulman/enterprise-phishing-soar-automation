# tests/conftest.py
import socket

import pytest
import requests


class NetworkCallBlocked(Exception):
    """Raised when code under test tries to reach the network without a mock in place."""


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    # any request that is not explicitly mocked fails loudly. NetworkCallBlocked is not a requests exception,
    # so a forgotten mock cannot be mistaken for an expected enrichment failure
    def _blocked(*args, **kwargs):
        raise NetworkCallBlocked("test attempted a real network call")

    monkeypatch.setattr(requests.sessions.Session, "request", _blocked)
    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


@pytest.fixture(autouse=True)
def api_keys(monkeypatch):
    # dummy keys so tests never depend on (or use) a real .env
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-vt-key")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuseipdb-key")


@pytest.fixture
def fake_get(monkeypatch):
    """Install a handler(url, **kwargs) as requests.get; returns the list of URLs requested."""
    calls = []

    def install(handler):
        def _get(url, **kwargs):
            calls.append(url)
            return handler(url, **kwargs)

        monkeypatch.setattr(requests, "get", _get)
        return calls

    return install
