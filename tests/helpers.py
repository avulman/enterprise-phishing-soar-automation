# tests/helpers.py
# Shared fakes for tests. Every external API is replaced by these; no test talks to the network.
import requests


class FakeResponse:
    def __init__(self, status_code=200, body=None, invalid_json=False):
        self.status_code = status_code
        self._body = body
        self._invalid_json = invalid_json
        self.headers = {}
        self.text = "" if body is None else str(body)

    def json(self):
        if self._invalid_json:
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return self._body


def vt_body(malicious=0, suspicious=0, harmless=60, undetected=20):
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "timeout": 0,
                }
            }
        }
    }


def abuse_body(score=0, reports=0):
    return {"data": {"abuseConfidenceScore": score, "totalReports": reports, "countryCode": "US", "isp": "Example ISP"}}


def respond(response):
    """Handler that returns the same response for every request."""
    return lambda url, **kwargs: response


def raise_(exc):
    """Handler that raises the given exception for every request."""
    def _handler(url, **kwargs):
        raise exc
    return _handler


def route(vt=None, abuse=None, graph=None):
    """Handler that dispatches by API host; an unrouted host fails the test."""
    def _handler(url, **kwargs):
        for host, handler in (("virustotal.com", vt), ("abuseipdb.com", abuse), ("graph.microsoft.com", graph)):
            if host in url:
                if handler is None:
                    raise AssertionError(f"unexpected call to {host}: {url}")
                return handler(url, **kwargs)
        raise AssertionError(f"unexpected URL: {url}")
    return _handler


# Transport and HTTP failures shared by both enrichment sources: (id, handler, expected reason substring)
TRANSPORT_FAILURES = [
    ("http_429", respond(FakeResponse(429)), "rate limited (HTTP 429)"),
    ("http_500", respond(FakeResponse(500)), "unexpected HTTP 500"),
    ("http_401", respond(FakeResponse(401)), "unexpected HTTP 401"),
    ("timeout", raise_(requests.Timeout("read timed out")), "timed out"),
    ("connection_error", raise_(requests.ConnectionError("connection refused")), "request failed: ConnectionError"),
    ("invalid_json", respond(FakeResponse(200, invalid_json=True)), "not valid JSON"),
]

FAILURE_IDS = [f[0] for f in TRANSPORT_FAILURES]
