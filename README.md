# Enterprise Phishing SOAR Automation

A Security Orchestration, Automation, and Response (SOAR) pipeline for phishing triage in Microsoft 365. When a user reports a phishing email, the engine locates the original message in the reporter's mailbox through Microsoft Graph, extracts its indicators, enriches them with VirusTotal and AbuseIPDB, and scores the email as `malicious`, `needs_review`, or `clean`. For malicious emails it hunts for similar messages across every mailbox in the tenant and builds a list of recommended remediation actions. Every analyzed email results in a ServiceNow incident containing the full analysis.

Design choices:
- Modular stages (ingest, analysis, enrichment, scoring, hunting, response, ticketing), each in its own package
- Duplicate-safe processing through a persisted ticket map and a 'Processed' folder
- Fail-closed enrichment: if a threat-intelligence lookup fails, the email can never be scored `clean`
- Microsoft Graph throttling (HTTP 429) during the org-wide hunt is handled with `Retry-After` backoff
- All credentials come from environment variables; none are stored in source code

Recommended actions are written into the ServiceNow incident for an analyst to carry out. They are structured so they can later be wired into defensive tooling, for example blocking a sender in Exchange, blocking a malicious hash in EDR, checking proxy logs for visits to a phishing URL, or deleting the matching emails from user inboxes.

---

## High-level Diagram

<img width="1196" height="196" alt="PhishSOAR drawio" src="https://github.com/user-attachments/assets/be479873-53ad-4022-ab3b-a574b0b8ca0c" />

---

## End-to-end lifecycle

When a user reports a suspicious email in Outlook:

1. **Report Submission**: Microsoft Defender for Office 365 (user-reported message settings) delivers a "report wrapper" email to the reporting mailbox configured in `MAILBOX`. The engine reads two things from the wrapper: its sender (the reporting user) and its subject, which has the form `Phishing: <report id>|<reporter address>|(<original subject>) ...` (`Junk:` reports are also accepted). If the wrapper's sender is not usable, the reporter address from the subject is used.

2. **Mailbox Routing**: An Exchange Online mailbox rule moves report wrappers into a top-level folder named 'Reported Emails' in the reporting mailbox, separating them from normal mail flow. A second top-level folder, 'Processed', receives wrappers after they have been handled.

3. **Message Detection**: The SOAR engine polls the reporting mailbox's top-level 'Reported Emails' folder every 5 seconds through Microsoft Graph (`GET /users/{mailbox}/mailFolders/{id}/messages`, following `@odata.nextLink` pagination). Duplicate processing is prevented in two ways: each wrapper's Graph message ID is recorded in a local state file (`state/servicenow_tickets.json`) once its ServiceNow incident is created, and IDs already in that file are skipped; and processed wrappers are moved to the 'Processed' folder so they are no longer listed. The state file is reloaded at startup and after any loop error.

4. **Locating the Original Email**: Reported emails are moved to the reporter's Deleted Items folder. The engine searches that folder through Graph `$search` for the original subject (up to 15 candidates) and picks the best match: an exact subject match first, then a partial match, then the most recent. It then fetches the full message through Graph: subject, sender, received time, body, the complete internet message header set, and attachments.

5. **Header Analysis**: From the message headers the engine extracts:
   - SPF, DKIM, and DMARC results from the `Authentication-Results` header
   - The `Received` hop chain and the IP addresses at each hop
   - Every valid IPv4 and IPv6 address that appears in any header value

6. **Indicator Extraction**: The engine collects the indicators that are sent for enrichment:
   - URLs found in the body
   - Domains found in the body or in those URLs, normalized (lowercased, `www.` removed)
   - IP addresses found in the headers
   - SHA256 hashes computed from the bytes of each file attachment

   URLs and domains on the allowlist in `analysis/url_filter.py` (for example `microsoft.com` and `google.com`) are skipped.

7. **Threat Intelligence Enrichment**:
   - **VirusTotal API v3**: URLs, domains, header IPs, and attachment hashes. The engine reads each indicator's last analysis statistics (malicious, suspicious, harmless, and undetected engine counts).
   - **AbuseIPDB API v2** (`/check`, reports from the last 90 days): header IPs. The engine reads the abuse confidence score, total report count, country, and ISP.

8. **Deterministic Risk Scoring Engine**: A rule-based scoring engine adds weighted points for each indicator that threat intelligence flags as malicious. A VirusTotal signal fires when VirusTotal reports at least 10 malicious + suspicious engine detections; the AbuseIPDB signal fires when an IP's abuse confidence score is 75 or higher.

   | Signal (per flagged indicator) | Points |
   |---|---|
   | Attachment SHA256 (VirusTotal) | +50 |
   | URL (VirusTotal) | +40 |
   | Domain (VirusTotal) | +35 |
   | Header IP (VirusTotal) | +15 |
   | Header IP (AbuseIPDB confidence >= 75) | +15 |

   The two IP signals are independent, so one IP flagged by both sources adds 30 points.

   The score (capped at 100) maps to one of three verdicts:

   | Verdict | Rule | ServiceNow impact / urgency |
   |---|---|---|
   | `malicious` | score ≥ 5 | 1 / 1 |
   | `needs_review` | score < 5 and at least one enrichment lookup failed | 2 / 2 |
   | `clean` | score < 5 and every enrichment lookup succeeded | 3 / 3 |

   Enrichment fails closed: a missing API key, timeout, HTTP 429, any other non-200 response, or a malformed response from a threat-intelligence source, or an attachment that cannot be retrieved or decoded, means the email cannot be `clean`. Malicious evidence still produces `malicious`. A VirusTotal 404 (indicator never seen) is treated as no data, not as a failure.

   The engine returns the score, the verdict, and the reasons behind it: one line per scoring signal and one line per failed lookup naming the source and the error. All thresholds and weights live in `config.py`.

9. **Org-wide Similar Email Hunt** (`malicious` only): The engine lists user mailboxes through Graph `/users` (up to `HUNT_ALL_USERS_MAX`, default 500) and searches each one for messages with exactly the same subject or exactly the same sender address as the reported email. For each match it fetches the message headers and records which of the original email's `Received` IPs also appear in the match. The hunt stops after `HUNT_MAX_HITS_TOTAL` matches (default 250) and never searches the reporting mailbox. If Graph throttles a request, the hunt waits for the `Retry-After` interval (1 to 30 seconds) and retries.

10. **Recommended Actions** (`malicious` only): The engine builds a list of:
    - **Block Sender**: the reported email's sender address
    - **Block Domain**: each domain with at least 10 VirusTotal detections
    - **Delete Email**: the reporter's copy and every hunt match, identified by mailbox, received time, subject, and Graph message ID

11. **Incident Creation (ServiceNow)**: For every analyzed email, whatever the verdict, the engine creates an incident through the ServiceNow Table API (`POST /api/now/table/incident`), authenticated with an OAuth2 client-credentials token that is cached until shortly before it expires. The incident contains:
    - **Short description**: `[PhishSOAR] <VERDICT> (score=<n>) Subject: <original subject>`
    - **Description**: the reporter, the original sender, subject, received time, and message ID, the wrapper details, SPF/DKIM/DMARC results, the hop chain, every enrichment result, the scoring block with its reasons, and for malicious emails the affected users from the hunt and the recommended actions
    - **Category / subcategory**: Security / Email
    - **Impact and urgency**: set from the verdict (see the table above)

12. **Post-processing**: After the incident is created, the wrapper's Graph message ID is saved to `state/servicenow_tickets.json` and the wrapper is moved to the 'Processed' folder.

---

## Engine on Display

A run against a demo tenant: the reported email is detected, analyzed, and enriched, and a malicious domain triggers the org-wide hunt.
<img width="1787" height="1527" alt="1" src="https://github.com/user-attachments/assets/3ad29506-6ce2-438a-85a0-00d28b937646" />
<img width="1792" height="1368" alt="2" src="https://github.com/user-attachments/assets/4c283eca-30ca-479d-b650-57438642e89f" />

The ServiceNow incident is created with its fields filled in and the full analysis in the description, ready for an analyst.
<img width="1665" height="961" alt="4" src="https://github.com/user-attachments/assets/67faa512-fdde-4985-95e1-5b55d8e398d2" />

---

## Tech Stack

- Python 3.11+
- Microsoft Graph API (Exchange Online mailbox access, user enumeration)
- Microsoft Defender for Office 365 (user-reported message wrappers)
- ServiceNow Table API (incident management)
- VirusTotal API v3
- AbuseIPDB API v2
- MSAL (OAuth2 client-credentials authentication to Microsoft Entra ID / Azure AD)
- pytest (test suite)

---

## Configuration

Cloud Accounts:
- Microsoft 365 Developer Tenant (E3)
- Microsoft Defender for Office365
- ServiceNow Developer Instance
- VirusTotal API Key
- AbuseIPDB API Key

Local Execution Environment:
- Python 3.11 or newer (the code uses `datetime.UTC`; Ubuntu 22.04's default Python 3.10 is too old, Ubuntu 24.04 LTS ships 3.12)
- VirtualBox or VMWare
- Minimum 2 CPU cores
- 4 GB RAM
- 40 GB disk

Install and run:
```bash
pip install -r requirements.txt
cp .env.example .env   # then fill in every required value
python3 main.py
```

Mailboxes (add licenses: Exchange Online):
john.silly@yourtenant.onmicrosoft.com
lebronjames@yourtenant.onmicrosoft.com
reportedemails@yourtenant.onmicrosoft.com

Reporting mailbox setup:
- In Microsoft Defender, set the user-reported message destination to the reporting mailbox (`MAILBOX`).
- In the reporting mailbox, create the top-level folders 'Reported Emails' and 'Processed', and a mailbox rule that moves report wrappers into 'Reported Emails'.

Azure App Registration and Microsoft Graph Authentication:
The app registration lets the SOAR engine authenticate to Microsoft Graph with the OAuth2 client-credentials flow.
- Note the Client ID and Tenant ID.
- Add the application permissions `Mail.ReadWrite` and `User.Read.All` and grant admin consent (see Security Model below).
- Create a client secret and save its value.

Store secrets in environment variables in a `.env` file (gitignored). Copy `.env.example`, which lists every variable below. On startup, `main.py` checks the required variables and exits with a message naming any that are missing or empty.

| Variable | Required | Purpose |
|---|---|---|
| `TENANT_ID` | yes | Azure AD tenant (Directory) ID |
| `CLIENT_ID` | yes | App Registration client ID |
| `CLIENT_SECRET` | yes | App Registration client secret value |
| `MAILBOX` | yes | Reporting mailbox that receives the report wrapper emails (e.g. `reportedemails@yourtenant.onmicrosoft.com`); also excluded from the org-wide hunt |
| `SN_INSTANCE` | yes | ServiceNow instance URL (e.g. `https://devXXXXX.service-now.com`) |
| `SN_CLIENT_ID` | yes | ServiceNow OAuth client ID |
| `SN_CLIENT_SECRET` | yes | ServiceNow OAuth client secret |
| `VIRUSTOTAL_API_KEY` | yes | VirusTotal API v3 key |
| `ABUSEIPDB_API_KEY` | yes | AbuseIPDB API v2 key |
| `SN_OAUTH_SCOPE` | no | ServiceNow OAuth scope, if your OAuth application requires one |
| `SN_OAUTH_TOKEN_URL` | no | ServiceNow token endpoint (default `{SN_INSTANCE}/oauth_token.do`) |
| `HUNT_ALL_USERS_MAX` | no | Maximum mailboxes searched by the org-wide hunt (default 500) |
| `HUNT_CANDIDATES_PER_MAILBOX` | no | Search results examined per mailbox (default 25) |
| `HUNT_MAX_HITS_TOTAL` | no | Maximum matches collected across all mailboxes (default 250) |

---

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The pytest suite mocks every external API (Microsoft Graph, VirusTotal, AbuseIPDB, ServiceNow) and blocks real network access, so it needs no credentials. It covers:
- Enrichment failures for both threat-intelligence sources (HTTP 429, other non-200 responses, timeouts, connection errors, malformed responses, missing API keys) producing `needs_review`, with the failed source and reason logged
- Attachments that cannot be retrieved, decoded, or looked up producing `needs_review`
- All three verdict tiers, each scoring signal and its weight, and the AbuseIPDB threshold and weighting
- ServiceNow impact/urgency for each verdict, and the startup check for required environment variables

---

## Security Model and Access Control

Microsoft Graph application permissions:
| Permission | Used for |
|---|---|
| `Mail.ReadWrite` | Reading report wrappers and reported emails, searching mailboxes during the hunt, reading attachments, and moving wrappers to 'Processed' (includes read access) |
| `User.Read.All` | Listing user mailboxes for the org-wide hunt |

Application permissions apply tenant-wide, which the org-wide hunt relies on to search every mailbox. If you restrict mailbox access with an Exchange Application Access Policy or RBAC for Applications, the scope must include every mailbox the hunt should search, as well as the reporting mailbox.

Authentication:
- Microsoft Graph: OAuth2 client-credentials flow through MSAL
- ServiceNow: OAuth2 client-credentials grant
- VirusTotal and AbuseIPDB: API keys sent in request headers

ServiceNow Service Account:
Dedicated ServiceNow account (svc_soar) was provisioned to enable secure, programmatic incident creation.
The 'itil' role was assigned to create incident records, read incident metadata/status, and update incident fields.
ACL was configured to restrict the service account to the incident table (incident) via the Table API (/api/now/table/incident)

No credentials are stored in source code (no basic authentication); all secrets are read from environment variables.

---
