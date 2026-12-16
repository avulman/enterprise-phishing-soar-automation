# tests/test_attachments.py
# Attachment hashing and VirusTotal lookup, including the fail-closed paths.
import base64
import hashlib

import pytest

from analysis.scoring_engine import score_email
from processors.attachment_processor import process_attachments_for_email
from helpers import FAILURE_IDS, TRANSPORT_FAILURES, FakeResponse, respond, route, vt_body

PAYLOAD = b"%PDF-1.7 fake invoice"
PAYLOAD_SHA256 = hashlib.sha256(PAYLOAD).hexdigest()


def _email(*attachments):
    return {"id": "msg-1", "attachments": list(attachments)}


def _file_attachment(content_bytes=None, att_id="att-1"):
    att = {"@odata.type": "#microsoft.graph.fileAttachment", "id": att_id, "name": "invoice.pdf",
           "contentType": "application/pdf", "size": len(PAYLOAD)}
    if content_bytes is not None:
        att["contentBytes"] = content_bytes
    return att


def _process(*attachments):
    results = process_attachments_for_email(token="test-token", mailbox="user@example.test", email=_email(*attachments))
    return results, score_email(att_results=results)


def test_attachment_is_hashed_and_looked_up(fake_get):
    calls = fake_get(route(vt=respond(FakeResponse(200, vt_body(malicious=0)))))
    results, verdict = _process(_file_attachment(base64.b64encode(PAYLOAD).decode()))

    assert results[0]["sha256"] == PAYLOAD_SHA256
    assert calls == [f"https://www.virustotal.com/api/v3/files/{PAYLOAD_SHA256}"]
    assert verdict["verdict"] == "clean"


def test_malicious_attachment(fake_get):
    fake_get(route(vt=respond(FakeResponse(200, vt_body(malicious=12)))))
    results, verdict = _process(_file_attachment(base64.b64encode(PAYLOAD).decode()))

    assert results[0]["verdict"] == "MALICIOUS"
    assert verdict["verdict"] == "malicious"
    assert verdict["score"] == 50


@pytest.mark.parametrize("failure_id, handler, reason", TRANSPORT_FAILURES, ids=FAILURE_IDS)
def test_attachment_lookup_failure_gives_needs_review(fake_get, failure_id, handler, reason):
    fake_get(route(vt=handler))
    results, verdict = _process(_file_attachment(base64.b64encode(PAYLOAD).decode()))

    assert results[0]["verdict"] == "ENRICHMENT_ERROR"
    assert verdict["verdict"] == "needs_review"
    assert any("virustotal" in r and reason in r for r in verdict["reasons"])


def test_attachment_lookup_missing_key_gives_needs_review(fake_get, monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY")
    fake_get(route(vt=respond(FakeResponse(200, vt_body()))))
    _, verdict = _process(_file_attachment(base64.b64encode(PAYLOAD).decode()))
    assert verdict["verdict"] == "needs_review"


def test_unknown_hash_404_is_no_signal(fake_get):
    fake_get(route(vt=respond(FakeResponse(404))))
    _, verdict = _process(_file_attachment(base64.b64encode(PAYLOAD).decode()))
    assert verdict["verdict"] == "clean"


@pytest.mark.parametrize("graph_status", [403, 429, 503])
def test_attachment_that_cannot_be_retrieved_gives_needs_review(fake_get, graph_status):
    # no contentBytes in the message, and fetching the attachment from Graph fails
    fake_get(route(graph=respond(FakeResponse(graph_status, {"error": {"code": "x"}}))))
    results, verdict = _process(_file_attachment(content_bytes=None))

    assert results[0]["verdict"] == "NO_BYTES"
    assert verdict["verdict"] == "needs_review"
    assert any("could not be retrieved" in r for r in verdict["reasons"])


def test_attachment_that_cannot_be_decoded_gives_needs_review(fake_get):
    fake_get(route())  # no API should be called
    results, verdict = _process(_file_attachment(content_bytes="abc"))  # invalid base64 padding

    assert results[0]["verdict"] == "DECODE_ERROR"
    assert verdict["verdict"] == "needs_review"


def test_non_file_attachment_is_no_signal(fake_get):
    fake_get(route())  # no API should be called
    item = {"@odata.type": "#microsoft.graph.itemAttachment", "id": "att-2", "name": "forwarded.eml"}
    results, verdict = _process(item)

    assert results == []
    assert verdict["verdict"] == "clean"
