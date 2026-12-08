# CYBERSHIELD PRO
## Smart Big Data Security & Threat Monitoring Platform

**Course:** CSI401 — Big Data Security  
**Project type:** Local-first Flask web application and CSI401 teaching demonstration  
**Technology:** Python, Flask, SQLite, Fernet, Flask-WTF, Flask-Limiter, openpyxl, HTML, CSS, JavaScript, Chart.js  
**Data policy:** Synthetic/de-identified samples only. Do not upload real personal, medical, national-ID, or payment information.

## Introduction

CyberShield Pro demonstrates a practical data-security workflow in one application: authenticate users, discover sensitive fields in tabular data, classify risk, create masked/pseudonymized/minimized copies, encrypt the source into a local vault, monitor events, raise and resolve alerts, and export reports. Dashboard figures and visualizations are calculated from the SQLite records at request time.

This is a college-level educational prototype. It is not a production-secure service, DLP engine, IBM Guardium deployment, SIEM integration, or legal compliance certificate.

## Problem statement

Teams can expose sensitive records when they do not know what fields a dataset contains, classify them inconsistently, share raw extracts, or fail to record access and incident response. Students need a demonstrable system that connects discovery and classification with data protection, monitoring, auditing, and privacy concepts.

## Objectives

1. Demonstrate safe registration, password hashing, role checks, login monitoring, and temporary lockout.
2. Scan CSV and Excel datasets for common PII, PHI indicators, payment-card-like values, national-ID-shaped values, DOB fields, and configurable sensitive columns.
3. Show field-level findings, classifications, risk, and masked examples without printing raw matches in scan findings.
4. Encrypt uploaded originals and transformed copies before storing them in SQLite; audit controlled decryption and exports.
5. Create database-backed alerts and audit history, with a clearly synthetic threat simulation.
6. Demonstrate privacy concepts: minimization, pseudonymization, optional retention dates, privacy workflows, and a simulated breach notification.
7. Provide useful inventory, incident, audit, and privacy reports, while documenting limitations.

## Architecture

```mermaid
flowchart LR
    Browser[Browser UI and Chart.js] --> Flask[Flask routes, CSRF and roles]
    Flask --> Discover[CSV / Excel scanner and classification]
    Discover --> Protect[Mask, pseudonymize, minimize, Fernet encrypt]
    Protect --> DB[(SQLite: users, datasets, alerts, audit, privacy)]
    Flask --> Monitor[Authentication, alerts and audit]
    Monitor --> DB
    Flask --> Reports[Masked CSV and privacy reports]
```

### Request and data flow

1. A user uploads a CSV or `.xlsx`; extension and size checks run before parsing.
2. A field-aware and content-pattern scanner records counts and masked examples. It does not save raw matches in the audit log.
3. Original bytes and masked, pseudonymized, and minimized CSV representations are encrypted with Fernet before insertion.
4. User ownership is checked before decrypt or download. Admin users can review the whole vault.
5. Authentication, access, scan, export, resolution, and privacy workflow events are written to SQLite.
6. Dashboard charts and statistics are generated from current database rows; no static activity figures are used.

## Technology stack

| Component | Use |
| --- | --- |
| Python + Flask | Server-side application and route handling |
| SQLite | Local relational storage; parameterized queries |
| Werkzeug security | Password hashing and verification |
| Flask-WTF | CSRF tokens on web forms |
| Flask-Limiter | In-memory rate limits for registration and login |
| cryptography / Fernet | Authenticated symmetric encryption for stored dataset content |
| openpyxl | Read-only `.xlsx` parsing |
| HTML/CSS/JavaScript | Responsive navy and teal security console |
| Chart.js | Interactive charts sourced from SQLite aggregates |
| unittest | Automated application tests with isolated temporary databases |

## Modules and features

### Authentication and authorization

- Registration creates normal-user accounts; roles are `user` and `admin`.
- Password hashes are stored with Werkzeug; plaintext passwords are never stored or audited.
- Registration checks minimum length and upper/lowercase, number, and symbol requirements.
- Sessions are HTTP-only and SameSite=Lax, use a 30-minute lifetime, and can be marked Secure for HTTPS deployments.
- Login has IP-based request rate limits and a per-account temporary lockout after five failed passwords.
- Admin-only routes include account management, alert resolution, audit/incident CSVs, and retention changes.
- New local databases bootstrap one admin account. Provide `CYBERSHIELD_ADMIN_PASSWORD` before first startup or copy the one-time random password printed to the terminal. Existing databases with an admin are not reset.

### Dashboard

Counts for registered active users, datasets, sensitive findings, encrypted datasets, open/resolved alerts, recent activity, security events, and dataset classifications are read from SQLite. Charts are interactive when the browser can load the Chart.js CDN asset.

### Data discovery and classification

- CSV and `.xlsx` support, up to 5 MB and 10,000 data rows per upload; up to 200 columns.
- Pattern/field checks for names identified by a column name, email addresses, mobile numbers, DOB/date patterns, national-ID-shaped values, Luhn-valid payment-card-shaped values, health terms, and configured sensitive field names.
- Each finding shows its column, detector, `Public`/`PII`/`Confidential`/`Restricted`/`PHI` sensitivity, risk, count, and masked examples.
- Configure custom field-name fragments with `CYBERSHIELD_CUSTOM_SENSITIVE_FIELDS`, a comma-separated environment variable. Default examples: `salary,bank_account,passport`.

**Detection limitation:** Rules are heuristics. They can miss values, flag unrelated content, and cannot establish whether a record is legally PII, PHI, or covered by a particular regulation. A human should review findings.

### Data Protection Centre

- Original upload bytes and transformed data are encrypted before SQLite storage.
- Fernet uses authenticated encryption (AES-128-CBC and HMAC-SHA256).
- Decryption and original export require an authenticated, dataset-authorized session; both are audited.
- **Masked** exports replace recognized sensitive fields with redacted values.
- **Pseudonymized** exports replace detected names with stable, non-reversible demonstration tokens and mask other matches.
- **Minimized** exports replace sensitive fields with `[REMOVED]`.
- File downloads are marked no-store and recorded in the audit trail.

### Encryption key management and recovery

- `CYBERSHIELD_FERNET_KEYS` accepts a comma-separated Fernet key ring. The first key encrypts new data; all listed keys are attempted for decryption.
- If configured, the local development `.fernet.key` remains in the decryption key ring as a fallback. Keep it until all data encrypted with it has been migrated and recovery tested.
- Without the environment key ring, the app uses `.fernet.key`. On first run it creates this file only if there are no encrypted records. If encrypted records exist but no key is present, startup fails rather than silently replacing a key.
- Generate a new Fernet key with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. To rotate, set `CYBERSHIELD_FERNET_KEYS` to `new-key,old-key`; retain a protected backup of every old key.
- Back up `cybershield.db` and the matching key material together in protected storage. Restoring only the database is not enough. Key loss permanently prevents decryption. This prototype has no automated re-encryption or key-rotation UI.

### Monitoring and audit

- Events include sign-in successes/failures, lockout, registration, denied access, scanning, decryption, exports, role changes, privacy workflows, alert resolution, and synthetic simulation.
- Audit rows include actor ID when available, event type, timestamp, dataset reference, result, and severity. Passwords, encryption keys, and raw dataset values are not logged.
- Alerts use Critical, High, Medium, or Low severity, status, event type, timestamp, and optional resolution notes.
- Admins can resolve alerts; resolution history remains in the alert row.
- Threat simulation creates five synthetic failed-login events from the reserved documentation address `192.0.2.44`. It makes no network connection and performs no real attack.

### Privacy and retention

- Privacy screen summarizes local datasets and offers educational Access, Rectification, Erasure, Portability, Restriction, and Breach simulation workflow records.
- Admins can set optional per-dataset retention dates. The app flags expired dates; it does not automatically erase datasets.
- Breach simulation creates a local incident only. It does not contact a regulator or data subject.
- This is a GDPR concepts demonstration, not legal advice, a fulfillment of statutory requests, or a compliance certification.

### Admin panel and reports

- Admins can review users, roles, active status, last login, failed attempts, dataset inventory, and recent login events.
- Normal users cannot access admin functions; users may export only datasets they own. Legacy records without an owner remain visible and accessible only to admins.
- Available reports: inventory CSV, security audit CSV (admin), incident CSV (admin), and privacy assessment text.
- CSV fields beginning with formula-trigger characters are escaped to reduce spreadsheet formula injection.

## Database structure

Migrations use `CREATE TABLE IF NOT EXISTS` and add missing columns in place. The existing `artifacts` table IDs and encrypted BLOB values are retained; migration adds random storage IDs, ownership/metadata, and encrypted transformed copies. The test suite compares legacy ciphertext before and after migration.

| Table | Main contents |
| --- | --- |
| `users` | Username/email, password hash, role, active flag, failed count, lockout and last-login times |
| `auth_attempts` | Account name, remote address, success flag and timestamp |
| `artifacts` | Original encrypted bytes, encrypted transformed copies, label, counts, ownership and retention date |
| `audit` | Timestamp, actor ID, event type, action, safe detail, dataset ID, result and severity; legacy columns retained |
| `alerts` | Timestamp, title/detail, severity/status, event type, dataset reference, resolution notes and resolver |
| `privacy_requests` | Request type, user, safe notes, status and timestamp |

## Installation and run (Windows VS Code PowerShell)

Open the existing project folder in VS Code, then run:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:CYBERSHIELD_SESSION_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
python app.py
```

Open **http://127.0.0.1:5000**. On a new database, the application prints a one-time randomly generated admin password in the terminal. Save it privately; it is not stored in plaintext. Existing admin accounts are not reset.

If PowerShell blocks virtual environment activation, use the interpreter directly:

```powershell
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:CYBERSHIELD_SESSION_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
& .\.venv\Scripts\python.exe app.py
```

The session secret command above generates a local secret. Set `CYBERSHIELD_ADMIN_PASSWORD` only if you want to supply your own private bootstrap password; do not put it in source control. Never commit `.fernet.key`, the SQLite database, session secrets, or credentials.

## Tests

Run the isolated automated suite from the project root:

```powershell
python -m unittest discover -s tests -v
```

The suite covers authentication, password validation, lockout, user/admin permissions, CSRF, route rendering, CSV and Excel uploads, PII/PHI-like detection, classification, masked/minimized exports, Fernet protection, alert creation/resolution, audit filtering, CSV reports, invalid extensions, oversized uploads, security headers, and legacy ciphertext preservation. Tests use temporary databases and do not migrate the user's live database.

## Screenshots checklist

- [ ] Admin dashboard with actual counts and both charts.
- [ ] CSV scan showing field-level sensitivity and masked examples.
- [ ] Excel scan showing detected columns.
- [ ] Vault showing encrypted item plus masked, pseudonymized, minimized, and authorized decrypt actions.
- [ ] Monitoring page with generated data-discovery alert and a clearly marked simulation alert.
- [ ] Audit filter results and report download.
- [ ] Privacy request workflow and assessment report.
- [ ] Admin user management and restricted normal-user view.
- [ ] Mobile-width navigation and tables.

## CSI401 syllabus mapping

| Unit / outcome | Project mapping |
| --- | --- |
| Unit I: Big Data and Data Security Basics | Discovery, classification, risk labels, CIA discussion, masking, minimization, encryption, audit and alerting |
| Unit II: Web Application Security | Flask application, CSRF, rate limiting, input/file checks, authorization; OWASP ZAP can be used as an external lab tool |
| Unit III: Compliance and Standards | PII/PHI indicators, privacy-by-design workflow, retention flags, simulated GDPR rights/breach workflow; no certification claim |
| Unit IV: Security Technologies | Data lifecycle protection, Fernet storage, masked and minimized derivatives, key recovery discussion |
| Unit V: IBM Guardium | Database activity monitoring concepts are explained; Guardium itself is not installed or integrated |
| Unit VI: Policies, Monitoring and Reporting | Severity alerts, audit filters, reports, synthetic events, dashboard charts |
| CO1–CO2 | Security concepts and sensitivity labels are explained in the UI and report |
| CO3 | Privacy and data protection are shown as broad security concerns |
| CO4–CO5 | Guardium use cases can be compared in viva; no untested integration is claimed |
| CO6 | Python workflow and synthetic data provide an applied case study |

## Limitations and safe-use notes

- Use synthetic data only. Do not use genuine Aadhaar, medical records, payment cards, credentials, or confidential organization data.
- The scanner is regex/header based, not an ML classifier or enterprise DLP. A detected number is not proof of a real identifier.
- Name values are pseudonymized deterministically for this demonstration; hashing names is not a substitute for a properly managed identity-token service.
- Fernet protects dataset BLOB contents, not all database metadata, logs, backups, memory, or traffic. SQLite and local key files are not hardened enterprise storage.
- Authentication, roles, CSRF, rate limiting, and headers are meaningful controls, but do not make this prototype production-secure. Rate limits use in-memory storage and are process-local.
- HTTPS, proxy configuration, strong persistent secrets, a managed KMS, multi-factor authentication, secure backups, audit tamper protection, review of uploads, and deployment hardening are not included.
- Chart.js and web fonts load from CDNs; the app's HTML and CSS still load locally if the network is unavailable, but interactive charts may not render offline.
- No IBM Guardium, QRadar, Splunk, GDPR certification, HIPAA certification, PCI validation, or ISO certification is included.

## Future scope

- Introduce managed key storage/rotation and encrypted backup recovery tests.
- Add better name/entity recognition, configurable rule editor, audit pagination, and scheduled retention enforcement with approval.
- Add deployment hardening, server-side distributed rate limiting, MFA, and a security review.
- Conduct an OWASP ZAP scan in an authorized isolated lab.
- Integrate with IBM Guardium, QRadar, or Splunk only in a provisioned environment and document tested connectors and mappings.

## Viva questions and answers

**1. What does data classification do?**  
It assigns handling labels based on detected content and business policy. This project uses column names and patterns as a teaching heuristic.

**2. How is sensitive content protected at rest?**  
The application encrypts uploaded bytes with Fernet before storing them as a SQLite BLOB. Fernet provides authenticated encryption; the key must be protected separately.

**3. What is the difference between masking and pseudonymization?**  
Masking hides values in a view/export. Pseudonymization replaces identifying values with tokens while retaining a repeatable association; it does not guarantee anonymity.

**4. How does the system prevent unauthorized data access?**  
Protected routes require a session, dataset access is checked against ownership, and administrative routes require the admin role. Sensitive actions are audited.

**5. How does login lockout work?**  
Five consecutive password failures for an account cause a temporary ten-minute lockout. Login requests also have an IP-based rate limit.

**6. Does a PHI keyword match establish HIPAA status?**  
No. It only flags a possible health-data indicator. Context and applicable rules determine legal status.

**7. How does key rotation work in this demonstration?**  
The environment key ring encrypts with its first key and tries all listed keys for decryption. Keep old keys in the ring and backed up until old data has been migrated and verified.

**8. What happens if the local key is deleted?**  
Ciphertext encrypted under that key cannot be recovered unless another valid key is available. Restore the matching key backup; the app intentionally does not silently replace a missing key when encrypted records exist.

**9. What is the difference between VA and PT?**  
Vulnerability assessment identifies and prioritizes potential weaknesses. Penetration testing safely validates selected weaknesses through authorized exploitation. Neither is performed automatically by this project.

**10. Is this a GDPR-compliant or Guardium-integrated product?**  
No. It demonstrates concepts locally. It does not certify compliance or connect to IBM Guardium, QRadar, or Splunk.


