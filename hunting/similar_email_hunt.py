# hunting/similar_email_hunt.py
import os
import time
import requests
from datetime import datetime, UTC
from typing import Dict, Any, List, Optional, Tuple

from analysis.header_analyzer import analyze_headers

GRAPH_URL = "https://graph.microsoft.com/v1.0"
REQUEST_TIMEOUT = 15
# retries per request when Graph throttles (HTTP 429); after that the request is given up so the hunt can finish
MAX_THROTTLE_RETRIES = 3
# default time budget for one org-wide hunt; when it runs out the hunt stops and reports what it found so far
HUNT_TIMEOUT_SECONDS = 600


class HuntTimeout(Exception):
    """The org-wide hunt used up its time budget."""


class MailboxUnavailable(RuntimeError):
    """A mailbox search failed for the whole mailbox (access denied, not found, or still throttled), not just one query."""


# search statuses that mean no query against this mailbox will succeed
MAILBOX_WIDE_STATUSES = {401, 403, 404}


# raise HuntTimeout once the hunt's deadline (a time.monotonic() value) has passed
def _check_deadline(deadline: Optional[float]) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise HuntTimeout("hunt time budget exhausted")

# mailboxes that should never be searched: the reporting mailbox configured in MAILBOX
def _excluded_hunt_mailboxes() -> set:
    mbx = (os.getenv("MAILBOX") or "").strip().lower()
    return {mbx} if mbx else set()


# URL-encode user/mailbox for safe insertion into Graph URL path segments
def _encode_user(user: str) -> str:
    return requests.utils.quote(user or "", safe="")


# ISO-8601 compliance SOC-grade logging time format
def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


# generic Graph GET wrapper returning (status_code, json_payload, response_headers)
def _graph_get(
    token: str,
    url: str,
    params: Optional[dict] = None,
    headers_extra: Optional[dict] = None,
    deadline: Optional[float] = None,
) -> Tuple[int, dict, dict]:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if headers_extra:
        headers.update(headers_extra)

    timeout = REQUEST_TIMEOUT
    if deadline is not None:
        timeout = min(timeout, max(deadline - time.monotonic(), 0.1))  # don't wait on Graph past the hunt's deadline
    try:
        r = requests.get(url, headers=headers, params=params, timeout=timeout)
    except requests.Timeout as e:
        if deadline is not None and time.monotonic() >= deadline:
            raise HuntTimeout("hunt time budget exhausted during a Graph request") from e
        raise

    try:
        j = r.json()
    except Exception:
        j = {"raw": r.text}

    return r.status_code, j, dict(r.headers)


# sleep using Retry-After (when present) with same bounds for backoff control
def _sleep_backoff(headers: dict, deadline: Optional[float] = None) -> None:
    ra = headers.get("Retry-After")
    try:
        s = int(ra) if ra else 5
    except Exception:
        s = 5
    s = min(max(s, 1), 30)
    if deadline is not None:
        s = min(s, max(deadline - time.monotonic(), 0))  # never sleep past the hunt's deadline
    time.sleep(s)


# produce a compact error string from a Graph error payload
def _graph_error_brief(payload: dict) -> str:
    if not isinstance(payload, dict):
        return str(payload)
    err = payload.get("error")
    if isinstance(err, dict):
        code = err.get("code")
        msg = err.get("message")
        return f"{code}: {msg}"
    return str(payload)


# enumerate user UPNs via Graph /users for org-wide hunts, returning (upns, diag_metadata)
# in a proper enterprise environment, instead of querying all user's it would be more effective to run a query in MS Defender for o365
def list_users_upns(token: str, max_users: int = 500, deadline: Optional[float] = None) -> Tuple[List[str], Dict[str, Any]]:

    diag: Dict[str, Any] = {
        "endpoint": "/users",
        "max_users": max_users,
        "status": None,
        "error": None,
        "returned": 0,
        "notes": [],
    }

    url = f"{GRAPH_URL}/users"
    params = {"$select": "userPrincipalName", "$top": 50}

    upns: List[str] = []
    throttled = 0
    unusable = 0  # user records without a usable userPrincipalName
    while url and len(upns) < max_users:
        if deadline is not None and time.monotonic() >= deadline:
            diag["error"] = "hunt timed out while listing users; user list is incomplete"
            break
        try:
            status, data, hdrs = _graph_get(token, url, params=params, deadline=deadline)
        except HuntTimeout:
            diag["error"] = "hunt timed out while listing users; user list is incomplete"
            break
        except requests.RequestException as e:
            diag["error"] = f"request failed ({type(e).__name__}); user list is incomplete"
            break
        params = None
        diag["status"] = status

        if status == 429:
            diag["notes"].append("throttled_429")
            throttled += 1
            if throttled > MAX_THROTTLE_RETRIES:
                diag["error"] = f"throttled (429) after {MAX_THROTTLE_RETRIES} retries; user list is incomplete"
                break
            _sleep_backoff(hdrs, deadline)
            continue

        if status != 200:
            diag["error"] = f"HTTP {status}: {_graph_error_brief(data)[:300]}"  # keep users from earlier pages
            diag["notes"].append("enumeration_failed")
            break

        vals = data.get("value") if isinstance(data, dict) else None
        if not isinstance(vals, list):
            diag["error"] = "HTTP 200 without a user list in the response; user list is incomplete"
            diag["notes"].append("enumeration_failed")
            break
        diag["returned"] += len(vals)

        for u in vals:
            upn = u.get("userPrincipalName") if isinstance(u, dict) else None
            upn = upn.strip().lower() if isinstance(upn, str) else ""
            if "@" not in upn:
                unusable += 1
                continue
            if upn in _excluded_hunt_mailboxes():
                continue
            upns.append(upn)
            if len(upns) >= max_users:
                break

        url = data.get("@odata.nextLink")

    if unusable and not diag["error"]:
        diag["error"] = f"{unusable} user record(s) without a usable userPrincipalName; user list is incomplete"

    if not upns and not diag["error"]:
        diag["notes"].append("enumeration_succeeded_but_empty")

    return upns, diag


# escape embedded quotes for safe insertion into AQS strings
def _aqs_escape(v: str) -> str:
    return (v or "").replace('"', '\\"').strip()


# wrap AQS query as a quoted phrase for Graph $search, escaping internal quotes
def _wrap_search_phrase(aqs_query: str) -> str:
    safe = (aqs_query or "").replace('"', '\\"')
    return f"\"{safe}\""


# search a mailbox using Graph $search (AQS), returning candidate message metadata objects
def _search_mailbox_candidates_aqs(
    token: str,
    mailbox: str,
    aqs_query: str,
    top: int = 25,
    _attempt: int = 0,
    deadline: Optional[float] = None,
) -> List[Dict[str, Any]]:
    mbx = (mailbox or "").strip().lower()
    if mbx in _excluded_hunt_mailboxes():
        return []

    user_seg = _encode_user(mbx)
    url = f"{GRAPH_URL}/users/{user_seg}/messages"

    params = {
        "$top": int(top),
        "$search": _wrap_search_phrase(aqs_query),
        "$select": "id,subject,receivedDateTime,from,internetMessageId",
    }

    _check_deadline(deadline)
    status, data, hdrs = _graph_get(
        token, url, params=params, headers_extra={"ConsistencyLevel": "eventual"}, deadline=deadline
    )

    if status == 429:
        if _attempt >= MAX_THROTTLE_RETRIES:
            raise MailboxUnavailable(f"Graph search throttled (429) after {MAX_THROTTLE_RETRIES} retries")
        _sleep_backoff(hdrs, deadline)
        return _search_mailbox_candidates_aqs(token, mailbox, aqs_query, top=top, _attempt=_attempt + 1, deadline=deadline)

    if status != 200:
        error = MailboxUnavailable if status in MAILBOX_WIDE_STATUSES else RuntimeError
        raise error(f"HTTP {status}: {_graph_error_brief(data)[:300]}")

    return data.get("value", []) or []


# fetch message's headers for later IP matching against original sender IP set
def _fetch_headers_for_message(
    token: str, mailbox: str, message_id: str, _attempt: int = 0, deadline: Optional[float] = None
) -> Optional[Dict[str, Any]]:
    mbx = (mailbox or "").strip().lower()
    if mbx in _excluded_hunt_mailboxes():
        return None

    user_seg = _encode_user(mbx)
    url = (
        f"{GRAPH_URL}/users/{user_seg}/messages/{message_id}"
        "?$select=id,subject,from,receivedDateTime,internetMessageHeaders"
    )

    _check_deadline(deadline)
    status, data, hdrs = _graph_get(token, url, params=None, deadline=deadline)
    if status == 429:
        if _attempt >= MAX_THROTTLE_RETRIES:
            return None  # match is kept without IP correlation
        _sleep_backoff(hdrs, deadline)
        return _fetch_headers_for_message(token, mailbox, message_id, _attempt=_attempt + 1, deadline=deadline)

    if status != 200:
        return None

    return data


# extract sender email address from a Graph message object
def _sender_addr(msg: Dict[str, Any]) -> str:
    return (((msg.get("from") or {}).get("emailAddress") or {}).get("address") or "").strip().lower()


# extract the raw subject from a Graph message object
def _subject_raw(msg: Dict[str, Any]) -> str:
    return (msg.get("subject") or "").strip()


# perform org-wide hunt by enumerating mailboxes and searching for exact subject and sender matches
def hunt_similar_emails_orgwide(
    token: str,
    *,
    original_subject: str,
    original_sender_email: str,
    original_sender_ips: List[str],
    max_users: int = 5,
    candidates_per_mailbox: int = 25,
    max_hits_total: int = 5,
    timeout_seconds: float = HUNT_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    started = now()
    deadline = time.monotonic() + timeout_seconds
    timed_out = False
    mailboxes_searched = 0

    subj_raw = (original_subject or "").strip()
    subj_cmp = subj_raw.lower()

    sender = (original_sender_email or "").strip().lower()
    ips_set = set([str(x).strip() for x in (original_sender_ips or []) if str(x).strip()])

    def out_of_time() -> bool:
        return time.monotonic() >= deadline

    unavailable: set = set()  # mailboxes whose searches fail as a whole; their remaining searches are skipped

    # run one mailbox search; None means it did not finish: the hunt ran out of time, or the search failed
    # (recorded in errors). Either way the caller keeps the candidates it already has.
    def search(mbx: str, query: str, label: str) -> Optional[List[Dict[str, Any]]]:
        nonlocal timed_out
        try:
            found = _search_mailbox_candidates_aqs(token, mbx, query, top=candidates_per_mailbox, deadline=deadline)
        except HuntTimeout:
            timed_out = True
            return None
        except Exception as e:
            if isinstance(e, MailboxUnavailable):
                unavailable.add(mbx)
            errors.append({"mailbox": mbx, "error": f"{label} search failed: {e}"})
            found = None
        timed_out = timed_out or out_of_time()  # a late response is still used, but nothing new is started
        return found

    targets, enum_diag = list_users_upns(token, max_users=max_users, deadline=deadline)
    if out_of_time() or (enum_diag.get("error") or "").startswith("hunt timed out"):
        timed_out = True
    targets_mode = "all"

    targets = [t for t in targets if t and "@" in t and t not in _excluded_hunt_mailboxes()]
    q_subject_exact = f'subject:"{_aqs_escape(subj_raw)}"' if subj_raw else ""
    q_sender_exact = f"from:{sender}" if sender else ""

    matches: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    per_mailbox_stats: List[Dict[str, Any]] = []

    for mbx in targets:
        if timed_out or len(matches) >= max_hits_total:
            break

        if mbx in _excluded_hunt_mailboxes():
            continue

        try:
            candidate_map: Dict[str, Dict[str, Any]] = {}

            stats = {"mailbox": mbx, "subject_exact_hits": 0, "sender_exact_hits": 0}
            incomplete = False  # a search was cut short or failed; candidates already found are still kept
            headers_ok = True   # set False after a header fetch fails, so the rest skip IP correlation

            if q_subject_exact:
                r1 = search(mbx, q_subject_exact, "subject")
                incomplete = incomplete or r1 is None
                r1 = r1 or []
                stats["subject_exact_hits"] = len(r1)

                for c in r1:
                    mid = c.get("id")
                    if not mid:
                        continue

                    if _subject_raw(c).lower() != subj_cmp:
                        continue

                    if mid not in candidate_map:
                        candidate_map[mid] = {"msg": c, "reasons": set()}
                    candidate_map[mid]["reasons"].add("subject_exact")

            if q_sender_exact:
                # a query-specific failure (such as HTTP 400) on the subject search doesn't stop the sender search
                r2 = None if (timed_out or mbx in unavailable) else search(mbx, q_sender_exact, "sender")
                incomplete = incomplete or r2 is None
                r2 = r2 or []
                stats["sender_exact_hits"] = len(r2)

                for c in r2:
                    mid = c.get("id")
                    if not mid:
                        continue

                    if _sender_addr(c) != sender:
                        continue

                    if mid not in candidate_map:
                        candidate_map[mid] = {"msg": c, "reasons": set()}
                    candidate_map[mid]["reasons"].add("sender_exact")

            per_mailbox_stats.append(stats)

            for mid, entry in candidate_map.items():
                if len(matches) >= max_hits_total:
                    break

                c = entry["msg"]
                reasons = entry.get("reasons") or set()

                c_sender = _sender_addr(c)
                c_subject = _subject_raw(c)

                sender_ip_matches: List[str] = []
                full = None
                if headers_ok and not timed_out:
                    try:
                        full = _fetch_headers_for_message(token, mbx, mid, deadline=deadline)
                    except HuntTimeout:
                        timed_out = True  # this and the remaining matches are kept without IP correlation
                    except Exception as e:
                        headers_ok = False
                        errors.append({"mailbox": mbx, "error": f"header fetch failed: {e}; matches kept without IP correlation"})
                    timed_out = timed_out or out_of_time()
                if full:
                    findings = analyze_headers(full.get("internetMessageHeaders") or [])
                    received_ips = set(findings.get("all_received_ips") or findings.get("sender_ips") or [])
                    if ips_set:
                        sender_ip_matches = sorted(list(received_ips.intersection(ips_set)))

                matches.append({
                    "mailbox": mbx,
                    "message_id": mid,
                    "subject": c_subject,
                    "sender_address": c_sender,
                    "sender_ip_matches": sender_ip_matches,
                    "match_type": "+".join(sorted(list(reasons))) if reasons else "unknown",
                    "receivedDateTime": c.get("receivedDateTime"),
                })

            if not incomplete:
                mailboxes_searched += 1

        except Exception as e:
            mailboxes_searched += 1
            errors.append({"mailbox": mbx, "error": str(e)})

    dedup: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for m in matches:
        mbx = (m.get("mailbox") or "").strip().lower()
        mid = (m.get("message_id") or "").strip()
        if not mbx or not mid:
            continue
        if mbx in _excluded_hunt_mailboxes():
            continue
        dedup[(mbx, mid)] = m
    matches = list(dedup.values())

    finished = now()

    return {
        "started": started,
        "finished": finished,
        "targets_mode": targets_mode,
        "targets_count": len(targets),
        "mailboxes_searched": mailboxes_searched,
        "timed_out": timed_out,
        "timeout_seconds": timeout_seconds,
        "fallback_used": False,
        "excluded_mailboxes": sorted(list(_excluded_hunt_mailboxes())),
        "enumeration_diag": enum_diag,
        "search": {
            "subject": subj_raw,
            "sender_email": sender,
            "queries": {
                "subject_exact": q_subject_exact,
                "sender_exact": q_sender_exact,
            }
        },
        "per_mailbox_stats": per_mailbox_stats,
        "matches_count": len(matches),
        "matches": sorted(matches, key=lambda x: (x.get("mailbox") or "", x.get("receivedDateTime") or "")),
        "errors": errors,
    }


# format hunt results into a readable "Affected Users" block for console output or ticket notes
def format_affected_users(hunt: Dict[str, Any]) -> str:
    hunt = hunt or {}
    matches = hunt.get("matches") or []
    queries = ((hunt.get("search") or {}).get("queries") or {})
    excluded = hunt.get("excluded_mailboxes") or []

    lines = []
    lines.append("========================================= AFFECTED USERS ===========================================")
    lines.append(f"Org Hunt Started (UTC): {hunt.get('started')}")
    lines.append(f"Org Hunt Finished(UTC): {hunt.get('finished')}")
    lines.append(f"Targets Mode          : {hunt.get('targets_mode')}")
    lines.append(f"Targets Count         : {hunt.get('targets_count')}")
    listing_error = (hunt.get("enumeration_diag") or {}).get("error")
    if listing_error:  # mailboxes were missed, so "none" below does not mean nobody else received it
        lines.append(f"User Listing Error    : {listing_error}")
    lines.append(f"Search Sender         : {((hunt.get('search') or {}).get('sender_email'))}")
    lines.append(f"Search Subject        : {((hunt.get('search') or {}).get('subject'))}")
    lines.append(f"Matches Found         : {hunt.get('matches_count')}")
    if hunt.get("timed_out"):
        lines.append(
            f"Hunt Timed Out        : stopped after {hunt.get('timeout_seconds')}s, "
            f"{hunt.get('mailboxes_searched')} of {hunt.get('targets_count')} mailboxes searched (results are partial)"
        )
    lines.append("")

    lines.append("Search Queries Used:")
    lines.append(f"  - subject_exact : {queries.get('subject_exact')}")
    lines.append(f"  - sender_exact  : {queries.get('sender_exact')}")
    lines.append("")

    if not matches:
        if listing_error or hunt.get("timed_out") or hunt.get("errors"):  # "none" would be an unsupported all-clear
            lines.append("Affected Users: unknown (hunt results incomplete)")
        else:
            lines.append("Affected Users: none")
    else:
        lines.append("Affected Users:")

        by_user: Dict[str, List[Dict[str, Any]]] = {}
        for m in matches:
            by_user.setdefault(m.get("mailbox") or "unknown", []).append(m)

        for user in sorted(by_user.keys()):
            lines.append(f"\n- {user}")
            for hit in by_user[user]:
                ips = hit.get("sender_ip_matches") or []
                ip_str = ", ".join(ips) if ips else "NO_IP_MATCH_DATA"
                lines.append(f"    Message ID    : {hit.get('message_id')}")
                lines.append(f"    Subject       : {hit.get('subject')}")
                lines.append(f"    Sender Address: {hit.get('sender_address')}")
                lines.append(f"    Match Type    : {hit.get('match_type')}")
                lines.append(f"    Sender IP     : {ip_str}")
                lines.append("")

    errs = hunt.get("errors") or []
    if errs:
        lines.append("\nHunt Errors (partial):")
        for e in errs[:25]:
            lines.append(f"  - {e.get('mailbox')}: {e.get('error')}")
        if len(errs) > 25:
            lines.append(f"  ... ({len(errs) - 25} more)")
    return "\n".join(lines)
