# tests/test_servicenow_and_config.py
# Verdict -> ServiceNow severity mapping, and the startup check for required environment variables.
import pytest
import requests

import config
import integrations.servicenow as servicenow
from helpers import FakeResponse


@pytest.fixture
def servicenow_configured(monkeypatch):
    monkeypatch.setattr(servicenow, "SN_INSTANCE", "https://dev00000.service-now.com")
    monkeypatch.setattr(servicenow, "SN_CLIENT_ID", "test-client")
    monkeypatch.setattr(servicenow, "SN_CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(servicenow, "SN_OAUTH_TOKEN_URL", "https://dev00000.service-now.com/oauth_token.do")
    monkeypatch.setitem(servicenow._TOKEN_CACHE, "access_token", None)
    monkeypatch.setitem(servicenow._TOKEN_CACHE, "expires_at", 0)

    posted = []

    def fake_post(url, **kwargs):
        if url.endswith("/oauth_token.do"):
            return FakeResponse(200, {"access_token": "test-token", "expires_in": 3600})
        posted.append(kwargs["json"])
        return FakeResponse(201, {"result": {"sys_id": "abc", "number": "INC0000001"}})

    monkeypatch.setattr(requests, "post", fake_post)
    return posted


@pytest.mark.parametrize(
    "verdict, impact_urgency",
    [("malicious", ("1", "1")), ("needs_review", ("2", "2")), ("clean", ("3", "3"))],
)
def test_incident_impact_and_urgency_per_verdict(servicenow_configured, verdict, impact_urgency):
    result = servicenow.create_incident(short_description="s", description="d", severity=verdict)
    payload = servicenow_configured[-1]
    assert (payload["impact"], payload["urgency"]) == impact_urgency
    assert result["number"] == "INC0000001"


# --- startup check -----------------------------------------------------------------------------------------

@pytest.fixture
def no_dotenv(monkeypatch):
    # isolate from any real .env on the machine running the tests
    monkeypatch.setattr(config, "load_dotenv", lambda *a, **k: None)
    for name in config.REQUIRED_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def test_validate_env_lists_every_missing_variable(no_dotenv, monkeypatch):
    monkeypatch.setenv("TENANT_ID", "t")
    monkeypatch.setenv("MAILBOX", "   ")  # blank counts as missing

    with pytest.raises(SystemExit) as exc:
        config.validate_env()

    message = str(exc.value)
    expected_missing = [n for n in config.REQUIRED_ENV_VARS if n != "TENANT_ID"]
    assert message.startswith("Missing required environment variable(s): " + ", ".join(expected_missing))
    assert ".env.example" in message


def test_validate_env_passes_when_all_set(no_dotenv, monkeypatch):
    for name in config.REQUIRED_ENV_VARS:
        monkeypatch.setenv(name, "value")
    config.validate_env()


def test_env_example_lists_exactly_the_variables_the_code_uses():
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    example = set(re.findall(r"^([A-Z_]+)=", (root / ".env.example").read_text(), re.M))
    readme = set(re.findall(r"^\| `([A-Z_]+)` \|", (root / "README.md").read_text(encoding="utf-8"), re.M))

    code = set(config.REQUIRED_ENV_VARS)
    for path in root.rglob("*.py"):
        if ".venv" in path.parts or "tests" in path.parts:
            continue
        code |= set(re.findall(r'(?:getenv|environ\[)\(?\s*"([A-Z_]+)"', path.read_text(encoding="utf-8")))

    assert example == code
    assert readme == code
