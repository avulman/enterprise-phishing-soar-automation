# Enterprise Phishing SOAR Automation

Automated triage for user-reported phishing in Microsoft 365. When a user reports an email, the engine finds the original message through Microsoft Graph, enriches its indicators with VirusTotal and AbuseIPDB, scores it, hunts for copies across the tenant, and opens a ServiceNow incident with the full analysis and recommended actions.

**Built with:** Python · Microsoft Graph · Defender for Office 365 · VirusTotal API v3 · AbuseIPDB API v2 · ServiceNow Table API · MSAL · pytest

<img width="1196" height="196" alt="PhishSOAR drawio" src="https://github.com/user-attachments/assets/be479873-53ad-4022-ab3b-a574b0b8ca0c" />

## Highlights

- **Three-tier verdicts:** `malicious`, `needs_review`, or `clean`, with a written reason for every point scored
- **Fails closed:** if a threat-intelligence lookup fails (timeout, rate limit, missing key), the email can't be marked `clean`
- **Tenant-wide hunt:** finds other mailboxes that received the same email
- **Duplicate-safe:** handled reports are recorded on disk and moved to a 'Processed' folder
- **Tested:** a pytest suite with every external API mocked

## How it works

1. **Report:** Defender for Office 365 sends a report wrapper email to the reporting mailbox, and a mailbox rule files it in 'Reported Emails'.
2. **Detect:** the engine polls that folder through Graph every 5 seconds.
3. **Locate:** it reads the reporter and the original subject from the wrapper, then finds the original email in the reporter's Deleted Items with a Graph search.
4. **Analyze:** headers give SPF/DKIM/DMARC results, the `Received` hop chain, and IP addresses. The body gives URLs and domains (allowlisted domains are skipped). Attachments are hashed with SHA256.
5. **Enrich:** VirusTotal checks URLs, domains, IPs, and file hashes. AbuseIPDB checks IPs.
6. **Score:** weighted signals produce a score and a verdict (see [Scoring](#scoring)).
7. **Hunt** (malicious only): searches user mailboxes for the same subject or sender and compares `Received` IPs with the original.
8. **Recommend** (malicious only): block the sender, block flagged domains, and delete every copy found.
9. **Ticket:** opens a ServiceNow incident for every analyzed email, with impact and urgency set by the verdict, then moves the wrapper to 'Processed'.

## Scoring

Each indicator flagged by threat intelligence adds points; an indicator that isn't flagged adds nothing. VirusTotal flags an indicator at 10 or more malicious + suspicious detections (1 to 9 detections add 0). AbuseIPDB flags an IP at an abuse confidence score of 75 or more.

| Signal | Points |
|---|---|
| Attachment hash (VirusTotal) | +50 |
| URL (VirusTotal) | +40 |
| Domain (VirusTotal) | +35 |
| Header IP (VirusTotal) | +15 |
| Header IP (AbuseIPDB) | +15 |

The total score sets the verdict:

| Score | Verdict | ServiceNow impact / urgency |
|---|---|---|
| 0–14 | `clean` | 3 / 3 |
| 15–29 | `needs_review` | 2 / 2 |
| 30+ | `malicious` | 1 / 1 |

A flagged attachment, URL, or domain is strong evidence on its own (35 points or more), so it makes the email `malicious`. A single IP-reputation hit (15) only warrants a review, and two corroborating IP signals (30) make the email `malicious`.

| Example | Score | Verdict |
|---|---|---|
| Nothing flagged | 0 | `clean` |
| One IP flagged by AbuseIPDB | 15 | `needs_review` |
| One IP flagged by both VirusTotal and AbuseIPDB | 30 | `malicious` |
| One domain flagged by VirusTotal | 35 | `malicious` |
| A flagged URL and its flagged domain | 75 | `malicious` |

**Fails closed:** if any lookup failed, an email that would otherwise be `clean` is marked `needs_review` instead. A lookup fails on a missing API key, timeout, HTTP 429, any other non-200 response, a malformed response, or an attachment that can't be retrieved or decoded. Each failure is logged and listed in the ticket with its source and reason. A VirusTotal 404 (indicator never seen) counts as no data.

Scores are capped at 100. All thresholds and weights live in [`config.py`](config.py).

## Demo

Detection, header analysis, enrichment, and the tenant-wide hunt triggered by a malicious domain:
<img width="1787" height="1527" alt="1" src="https://github.com/user-attachments/assets/3ad29506-6ce2-438a-85a0-00d28b937646" />

Affected users, recommended actions, ticket creation, and the final score:
<img width="1792" height="1368" alt="2" src="https://github.com/user-attachments/assets/4c283eca-30ca-479d-b650-57438642e89f" />

The resulting ServiceNow incident, ready for an analyst:
<img width="1665" height="961" alt="4" src="https://github.com/user-attachments/assets/67faa512-fdde-4985-95e1-5b55d8e398d2" />

## Setup

**You need:** Python 3.11+, a Microsoft 365 tenant with Defender for Office 365, a ServiceNow instance, and VirusTotal and AbuseIPDB API keys.

**Microsoft 365:**
1. Point Defender's user-reported message destination at the reporting mailbox.
2. In that mailbox, create the top-level folders 'Reported Emails' and 'Processed', and a rule that moves report wrappers into 'Reported Emails'.
3. Register an app in Entra ID with the application permissions `Mail.ReadWrite` and `User.Read.All` (admin consent), and create a client secret.

**Install and run:**
```bash
pip install -r requirements.txt
cp .env.example .env   # fill in every required value
python3 main.py
```

`main.py` exits at startup with a clear message if any required variable is missing.

| Variable | Required | Purpose |
|---|---|---|
| `TENANT_ID` | yes | Entra ID tenant ID |
| `CLIENT_ID` | yes | App registration client ID |
| `CLIENT_SECRET` | yes | App registration client secret |
| `MAILBOX` | yes | Reporting mailbox; excluded from the hunt |
| `SN_INSTANCE` | yes | ServiceNow URL, e.g. `https://devXXXXX.service-now.com` |
| `SN_CLIENT_ID` | yes | ServiceNow OAuth client ID |
| `SN_CLIENT_SECRET` | yes | ServiceNow OAuth client secret |
| `VIRUSTOTAL_API_KEY` | yes | VirusTotal API key |
| `ABUSEIPDB_API_KEY` | yes | AbuseIPDB API key |
| `SN_OAUTH_SCOPE` | no | OAuth scope, if your ServiceNow app requires one |
| `SN_OAUTH_TOKEN_URL` | no | Token endpoint (default `{SN_INSTANCE}/oauth_token.do`) |
| `HUNT_ALL_USERS_MAX` | no | Mailboxes searched by the hunt (default 500) |
| `HUNT_CANDIDATES_PER_MAILBOX` | no | Search results checked per mailbox (default 25) |
| `HUNT_MAX_HITS_TOTAL` | no | Total matches collected (default 250) |
| `HUNT_TIMEOUT_SECONDS` | no | Time limit for one hunt; it then stops and reports partial results (default 600) |

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Every external API is mocked and real network access is blocked, so no credentials are needed. The suite covers each enrichment failure path, every verdict tier, the scoring weights including AbuseIPDB, the ServiceNow severity mapping, and the startup check.

## Security

- **Graph permissions:** `Mail.ReadWrite` reads reports, originals, and attachments, searches mailboxes during the hunt, and moves wrappers. `User.Read.All` lists mailboxes for the hunt. These apply tenant-wide; if you scope mailbox access (Application Access Policy or RBAC for Applications), include every mailbox the hunt should search.
- **Authentication:** Graph and ServiceNow use OAuth2 client credentials; VirusTotal and AbuseIPDB use API keys. All secrets are read from `.env`, never from source code.
- **ServiceNow:** a dedicated `svc_soar` account with the `itil` role, restricted by ACL to the incident table.
