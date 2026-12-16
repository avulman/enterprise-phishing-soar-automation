# Enterprise Phishing SOAR Automation

This is the documentation for a fully automated, enterprise-grade Security Orchestration, Automation, and Response (SOAR) pipeline for phishing incident triage and response within Microsoft 365 environments. This system programmatically ingests user-reported phishing submissions, reconstructs original email artifacts at the RFC 5322 level, performs deterministic and intelligence-driven indicator analysis, computes risk scoring based on multi-source threat intelligence, suggests remediation actions, and orchestrates automated incident creation and containment workflows via ServiceNow.

The platform is designed with production-grade principles including a modular design, idempotent processing, state persistence, fault tolerance, API rate-limit awareness, and least-privilege access control, enabling continuous and scalable autonomous phishing response operations.

This system also constructs a solid foundation for future scalability of logic and integration, allowing for even more advanced detection, scoring, and actionability. Recommended actions can be integrated with Defensive security tools to automatically perform containment and remediation actions. Some use cases include: automatically identifying if a malicious URL was navigated to in the environment, blocking a sender address from sending additional mail to user inboxes, or even remediating (deleting) similar malicious emails from user inboxes.

---

## High-level Diagram

<img width="1196" height="196" alt="PhishSOAR drawio" src="https://github.com/user-attachments/assets/be479873-53ad-4022-ab3b-a574b0b8ca0c" />

---

## End-to-end lifecycle

When a user reports a suspicious email in Outlook:
1. **Report Submission and Wrapper Generation**: Microsoft Defender for Office 365 encapsulates the reported message inside a structured "report wrapper" email and delivers it to a designated reporting mailbox. In enterprise environments, this is monitored by security analysts. This wrapper contains the original message as an RFC 822 (.eml) attachment along with reporting metadata.

2. **Mailbox Routing and Isolation**: Exchange Online mailbox rules automatically route report wrappers into a dedicated processing folder (e.g., Reported Emails), ensuring seperation from normal mail flow and enabling deterministic monitoring.

3. **Message Detection**: The SOAR engine polls the reporting mailbox's top-level 'Reported Emails' folder every 5 seconds through Microsoft Graph (`GET /users/{mailbox}/mailFolders/{id}/messages`, following `@odata.nextLink` pagination). Duplicate processing is prevented in two ways: each wrapper's Graph message ID is recorded in a local state file (`state/servicenow_tickets.json`) once its ServiceNow incident is created, and IDs already in that file are skipped; and processed wrappers are moved to the 'Processed' folder so they are no longer listed. The state file is reloaded at startup and after any loop error.

4. **Forensic Email Reconstruction**: The original message is extracted from the wrapper's .eml attachment and parsed at the RFC 5322 and MIME layer, enabling full forensic reconstruction including:
  - Complete SMTP header chain
  - Authentication verdicts (SPF, DKIM, DMARC)
  - Message metadata and envelope fields
  - MIME mody structure
  - Embedded URLs and artifacts
  - Attachments and encoded content
This reconstruction enables accurate attribution analysis and sender infrastructure tracing.

5. **Indicator Extraction and Normalization**: The engine performs deterministic indicator extraction across headers, body content, and attachments, identifying and normalizing:
  - Fully qualified URLs
  - Domains and subdomains
  - Sender and embedded email addresses
  - IPv4 and IPv6 addresses extracted from SMTP routing chains
  - File hashes (SHA256) computed from attachment payloads

6. **Threat Intelligence Enrichment**: Extracted indicators are enriched via external threat intelligence platforms to provide real-world reputation context:
  - VirusTotal API v3
  - AbuseIPDB repuation database
Enrichmentincludes:
  - Detection counts across antivirus engines
  - Malicious/suspicious verdict aggregation
  - Infrastructure abuse confidence scoring
  - Geographic and ASN attribution metadata
  - File hash intelligence correlation

7. **Deterministic Risk Scoring Engine**: A rule-based scoring engine adds weighted points for each indicator that threat intelligence flags as malicious. A VirusTotal signal fires when VirusTotal reports at least 10 malicious + suspicious engine detections; the AbuseIPDB signal fires when an IP's abuse confidence score is 75 or higher.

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

8. **Automated Incident Creation (ServiceNow integration)**: Upon classification, the system automatically generates a structural incident within ServiceNow using OAuth2 authenticated REST API integration.
Incident payload includes:
  - Reporter identity
  - Sender attribution
  - Subject and timestamps
  - Indicator analysis results
  - Threat intelligence findings
  - Risk score and classification verdict
  - Full forensic analysis summary
This ensures immediate SOC visbility and standardized incident tracking.

9. **Post-Processing and State Persistence**: Following successful processing, wrapper emails are moved into a dedicated 'Processed' folder to prevent duplicate analysis and ensure deterministic workflow execution.
    Processing state is persisted locally using structured state tracking files, enabling:
  - Crash recovery
  - Idempotent reprocessing prevention
  - Continuous exceution across restarts

---

## Engine on Display:
In under 10 seconds:
<img width="1787" height="1527" alt="1" src="https://github.com/user-attachments/assets/3ad29506-6ce2-438a-85a0-00d28b937646" />
<img width="1792" height="1368" alt="2" src="https://github.com/user-attachments/assets/4c283eca-30ca-479d-b650-57438642e89f" />

The email gets relocated to the 'Processed' folder in the email reports inbox:
<img width="1088" height="407" alt="3" src="https://github.com/user-attachments/assets/e0cc9f21-ce04-4168-9b6a-99a2200044ad" />

A ServiceNow incident ticket gets created with prepopulated fields, ready for analyst analysis. At this stage, additional logic can be built out to integrate with security tools to perform actions such as block malicious hashes in EDR, block network traffic to/from a malicious sender IP, investigate if any users have navigated to the phishing URL within the phishing email, and much, much more.
<img width="1665" height="961" alt="4" src="https://github.com/user-attachments/assets/67faa512-fdde-4985-95e1-5b55d8e398d2" />

---

## Tech Stack

Core technologies used:

- Python 3  (primary runtime)
- Microsoft Graph API (Exchange Online Access)
- Microsoft Defender for Office 365
- ServiceNow REST API (incident management)  
- VirusTotal API v3  
- AbuseIPDB API 
- OAuth2 Client Credentials authentication (Azure AD)
- Exchange Online mailbox infrastructure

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

Azure App Registration and Microsoft Graph Authentication:
Azure Application Registration allows the SOAR engine to authenticate to Microsoft Graph using OAuth2 Client Credentials flow.
Acquire Client ID and Tenant ID.
Add Mail.Read and Mail.ReadWrite permissions.

Client Secret:
Save secret value to enable OAuth authentication.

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

Required Microsoft Graph permissions:
Mail.Read (Application) - read access to reporting mailbox
Mail.ReadWrite (Application) - post-processing message state management
Exchange Application Access Policies can be applied to restrict mailbox access scope.
All authentication is performed using secure OAuth2 Client Credentials flow.

ServiceNow Service Account:
Dedicated ServiceNow account (svc_soar) was provisioned to enable secure, programmatic incident creation.
The 'itil' role was assigned to create incident records, read incident metadata/status, and update incident fields.
ACL was configured to restrict the service account to the incident table (incident) via the Table API (/api/now/table/incident)

No credentials are stored in source code (no basic authentication).

--- 

