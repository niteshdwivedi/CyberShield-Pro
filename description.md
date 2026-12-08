# CyberShield Pro
## Smart Big Data Security & Threat Monitoring Platform

> A local-first, full-stack educational security platform built for CSI401: Big Data Security.

CyberShield Pro brings data discovery, sensitivity classification, encryption, monitoring, audit, reporting, and privacy concepts together in one web application. It lets a student demonstrate how a tabular dataset moves from upload, through inspection and protection, into controlled access and reviewable security events.

**Course:** CSI401 — Big Data Security  
**Project category:** Full-stack Python web application  
**Primary use:** College project, laboratory demonstrations, and viva  
**Data policy:** Use synthetic or properly de-identified records only.

---

## 1. Technology stack and languages

### Languages used

| Language | Where it is used | Why it is used |
| --- | --- | --- |
| **Python** | `app.py`, application tests | Implements routes, authentication, database operations, scanning, classification, encryption, monitoring, and report generation. |
| **HTML** | Jinja templates in `templates/` | Defines the pages, navigation, forms, dashboards, tables, and alerts rendered by Flask. |
| **CSS** | `static/style.css` | Provides the responsive dark-navy and teal interface, dashboard cards, tables, forms, and mobile layouts. |
| **JavaScript** | `static/app.js` | Initializes interactive charts, the upload progress indicator, and client-side table filtering. |
| **SQL** | SQLite statements in `app.py` | Creates and migrates tables and reads/writes application records with parameterized queries. |
| **Markdown** | Project documentation | Explains the system, installation, safe use, project scope, and demonstration workflow. |

### Main libraries and components

| Technology | Role in the project |
| --- | --- |
| **Python 3** | Server-side implementation and test runtime. |
| **Flask** | Web framework, routing, templates, sessions, and request handling. |
| **SQLite** | Local relational database for users, encrypted datasets, alerts, audit events, and privacy workflow entries. |
| **Werkzeug security** | Hashes passwords and verifies submitted credentials. Plaintext passwords are not stored. |
| **Flask-WTF** | CSRF protection for state-changing forms. |
| **Flask-Limiter** | Rate limits registration and login requests using an in-memory limiter. |
| **cryptography / Fernet** | Authenticated symmetric encryption for original uploads and protected derivatives. |
| **openpyxl** | Reads `.xlsx` workbooks in read-only mode. |
| **Chart.js** | Renders the dashboard and alert-severity charts using database-derived values. |
| **unittest** | Exercises the application with isolated temporary databases and keys. |

The exact Python dependency ranges are listed in [requirements.txt](requirements.txt). The project does not use a front-end framework such as React or Vue: Flask renders HTML templates and JavaScript adds focused interactions.

---

## 2. Project introduction

Organizations collect more data than people can inspect manually. A spreadsheet may contain names, contact information, health-related fields, identifiers, or payment-like values. If this information is not discovered and classified, it may be stored or exported without suitable protection. Security teams also need a record of access, failed authentication, alerts, and incident handling.

CyberShield Pro is a teaching platform for these connected tasks. It combines a small data-protection workflow with a security console so learners can see why data identification, labels, encryption, access control, monitoring, and privacy practices work together.

### Problem statement

Students often learn security topics as separate definitions. A working example makes the relationships visible: discover data, determine a sensitivity label, protect the original, share a safer derivative, monitor access, and document the response. CyberShield Pro demonstrates this sequence using a local Flask application and synthetic data.

### Project objectives

1. Identify common sensitive-data patterns in CSV and Excel datasets.
2. Show field-level findings, sensitivity labels, risk levels, counts, and masked examples.
3. Encrypt original dataset content before storing it in the SQLite vault.
4. Demonstrate masked, pseudonymized, and minimized dataset derivatives.
5. Require authenticated, authorized access for sensitive decryption and downloads.
6. Record application activity and generate alerts from actual application events.
7. Demonstrate user and admin roles, login monitoring, temporary lockout, and CSRF controls.
8. Provide audit, inventory, incident, and educational privacy reports.
9. Map practical code behavior to the CSI401 Big Data Security syllabus.

---

## 3. System architecture

```mermaid
flowchart LR
    Browser[HTML, CSS, JavaScript, Chart.js] --> Flask[Flask routes, sessions, CSRF, roles]
    Flask --> Auth[Authentication and account monitoring]
    Flask --> Scan[CSV/XLSX discovery and classification]
    Scan --> Transform[Mask, pseudonymize, minimize]
    Transform --> Encrypt[Fernet authenticated encryption]
    Encrypt --> Store[(SQLite database)]
    Auth --> Store
    Flask --> Monitor[Alerts, audit, privacy workflows]
    Monitor --> Store
    Store --> Dashboard[Database-backed dashboard and reports]
    Dashboard --> Browser
```

### Typical dataset workflow

1. A user signs in and uploads a CSV or `.xlsx` dataset, or pastes synthetic CSV content.
2. The server validates the extension and upload size, parses a bounded number of rows and columns, and scans fields and values.
3. The scan classifies the dataset and displays masked examples; it does not show raw match examples in the findings table.
4. The original bytes and transformed CSV derivatives are encrypted before insertion into SQLite.
5. A sensitive classification can create an alert. The upload, export, and later decryption are recorded as audit events.
6. An authorized user can download a masked, pseudonymized, or minimized copy. Original decryption/export is explicit and audited.

### Dashboard data

Dashboard totals, activity summaries, dataset classification counts, and alert severity charts are derived from current SQLite rows. The application does not populate its main dashboard with hard-coded example metrics. Chart.js and web fonts are loaded from external CDNs, so interactive charts and remote fonts may not appear offline.

---

## 4. Feature descriptions

### 4.1 Authentication and account protection

- Registration creates a normal-user account. Admins can change roles and enable/disable accounts.
- Passwords are stored using Werkzeug password hashing, not as plaintext.
- Registration requires a minimum-length password with lower- and uppercase characters, a digit, and a symbol.
- Sessions use HTTP-only and SameSite=Lax cookies with a limited lifetime. Set `CYBERSHIELD_SESSION_KEY` to a private persistent value if sessions should survive restarts. Secure cookies are enabled when `CYBERSHIELD_HTTPS=1`.
- Login requests are rate-limited. Five consecutive failed password attempts for a known account trigger a temporary ten-minute lockout.
- Successful and failed authentication attempts are stored for security review. The application records a keyed hash reference for the remote address rather than keeping the raw address in the attempt table.
- A new local database creates an `admin` account and prints a one-time randomly generated password in the terminal unless `CYBERSHIELD_ADMIN_PASSWORD` is set before initial creation. Existing admin accounts are not reset on restart.

**Why this matters:** Authentication establishes who is using the tool. Roles and ownership checks limit which dataset and administrative actions are available to that user. Lockout and rate limiting demonstrate defenses against repeated password guessing.

### 4.2 Data discovery and classification

Supported inputs are CSV, UTF-8 text/CSV, and Excel `.xlsx`. The application limits request size to 5 MB, scans up to 10,000 data rows, and limits datasets to 200 columns.

Detection combines column-name hints with content patterns for:

- Email addresses.
- Mobile or telephone-like numbers.
- Names when a column is identified as a name field.
- National-ID-shaped values and common ID-related column names.
- Date patterns and date-of-birth column names.
- Payment-card-like values, with a Luhn check for card-shaped numbers.
- Health-related column names and selected health keywords.
- Configurable sensitive column-name fragments.

Configure custom fragments using `CYBERSHIELD_CUSTOM_SENSITIVE_FIELDS`, for example `salary,bank_account,passport`. This setting matches column names; it does not prove the contents are legally sensitive.

For each finding the interface can show the field/column, detection label, sensitivity, risk level, number of matches, and masked examples. Dataset labels include **Public**, **PII**, **Confidential**, **Restricted**, and **PHI**. Findings are heuristic; the classification is a demonstration policy rather than a legal determination.

**Why this matters:** Data discovery and classification help organizations apply appropriate controls. A file containing health, identity, financial, or contact data may need stronger handling than public information.

### 4.3 Data Protection Centre

The vault stores encrypted originals and encrypted transformed CSV copies. Available actions include:

- **Decrypt:** show an authorized, audited preview of the original content.
- **Original download:** return the original upload. This is treated as a sensitive export and logged.
- **Masked download:** hide detected sensitive fields in a CSV copy.
- **Pseudonymized download:** replace name values with stable demonstration tokens and mask other detected sensitive values.
- **Minimized download:** replace detected sensitive values with `[REMOVED]`.

Dataset ownership is checked before decrypting or downloading. Admins can review the broader inventory. Legacy datasets without an owner remain accessible only to admins.

**Pseudonymization caveat:** The demo name token is deterministic and based on a hash of the name. It illustrates a concept but is not a managed identity-token service and may be vulnerable to guessing. It should not be treated as anonymization.

### 4.4 Encryption and key management

Fernet supplies authenticated symmetric encryption for dataset BLOBs. The project uses the `cryptography` package. Fernet combines AES-128-CBC encryption with HMAC-SHA256 authentication.

- `CYBERSHIELD_FERNET_KEYS` accepts comma-separated keys. The first key encrypts new data; the key ring tries configured keys for decryption.
- If present, the local `.fernet.key` is also retained as a decryption fallback.
- On a new database, a local development key may be generated once. If encrypted records exist but no key is available, initialization refuses to silently replace it.
- The database and matching key must be backed up together. Losing the key makes its ciphertext unrecoverable.

**Why this matters:** Encryption at rest helps protect dataset contents if database files are accessed without the application. Key management is a separate requirement: encrypted data is only useful if authorized users can recover it and unauthorized users cannot obtain its key.

### 4.5 Security monitoring and incident handling

Application events include registration, successful/failed login, authentication lockout, denied access, scans, decryption, downloads, report exports, privacy workflow actions, account changes, and alert resolution.

Alerts have a timestamp, event type, title/detail, severity (`Critical`, `High`, `Medium`, or `Low`), status, dataset reference where relevant, and resolution notes. Admins can resolve an open alert and retain an incident note.

The threat-simulation action creates five synthetic authentication-failure events and a Critical alert. It performs no network requests or attack traffic; it is explicitly labelled as a classroom simulation.

**Why this matters:** Monitoring makes security events visible, and a resolution record demonstrates a basic incident workflow. Application-level logs are useful for learning but are not equivalent to database-native activity monitoring or a tamper-resistant enterprise SIEM.

### 4.6 Audit trail

Audit entries record an event timestamp, actor ID when available, event type, action, safe detail, result, severity, and dataset ID where relevant. The audit filters support date range, activity type, and user. Admin users can download the security audit CSV.

The app avoids adding passwords, encryption keys, and raw matched dataset values to its audit detail. Inventory report labels use dataset references instead of exposing original filenames.

### 4.7 Privacy and GDPR concepts

The privacy section demonstrates:

- Data minimization and pseudonymization through alternate exports.
- Educational Access, Rectification, Erasure, Portability, Restriction, and breach-simulation workflow records.
- Optional per-dataset retention dates, including an expired-date flag.
- A privacy assessment export summarizing local dataset/classification and request counts.
- A simulated breach alert that stays within this application.

Retention dates are tracked but do not automatically delete content. Rights-request entries are workflow examples; they do not execute the legal request against real records. Breach simulation does not notify a regulator or data subject.

### 4.8 Administration and reporting

The admin panel supports account role and active-state management, user activity review, login attempt monitoring, dataset inventory, open alert counts, and administrative exports. Normal users cannot open admin routes or download admin-only audit/incident reports.

Available reports include:

- Dataset inventory CSV.
- Security audit CSV (admin-only).
- Incident and alert CSV (admin-only).
- Educational privacy assessment text report.

CSV values that begin with spreadsheet formula trigger characters are prefixed to reduce CSV formula-injection risk.

---

## 5. Security controls in the application

| Control | How CyberShield Pro uses it | What it helps with |
| --- | --- | --- |
| Password hashing | Werkzeug password hashing and verification | Prevents plaintext password storage. |
| Session cookie options | HTTP-only, SameSite=Lax, finite lifetime; optional Secure flag | Reduces cookie exposure and cross-site request risk. |
| CSRF protection | Flask-WTF tokens on state-changing forms | Helps prevent cross-site form submission. |
| Rate limiting | Flask-Limiter on registration and login | Slows repeated authentication requests. |
| Temporary lockout | Five failed account passwords trigger ten minutes | Demonstrates account-level repeated-failure handling. |
| Role checks | Admin-only wrappers and normal-user role restrictions | Prevents normal accounts from opening administrative operations. |
| Ownership checks | Dataset owner validation before sensitive access | Limits users to their own uploaded datasets, except admins. |
| File validation | Extension allowlist, maximum request size, row/column bounds, parser validation | Limits common accidental/unsupported upload cases. |
| Random dataset references | `secrets`-generated identifiers separate public route refs from row IDs | Makes dataset URLs harder to guess. |
| Parameterized SQL | SQL values passed through placeholders | Reduces SQL injection risk in data queries. |
| Output escaping | Jinja autoescaping for normal template values | Reduces HTML injection risk in displayed user/data values. |
| Security headers | CSP, frame denial, nosniff, referrer and permissions policies; HSTS on HTTPS requests | Adds browser-side restrictions and safer defaults. |
| Encrypted storage | Fernet-encrypted originals and transformed copies in SQLite | Protects dataset content at rest when key handling is correct. |
| Audited access and exports | Decryption/download actions generate audit entries | Supports review of sensitive operations. |
| CSV export escaping | Formula-leading values are escaped | Reduces spreadsheet formula execution risk when opening CSV reports. |

These controls improve the teaching prototype but do **not** make it production-secure. See the limitations section below.

---

## 6. Database design

The app uses SQLite. On startup, database initialization creates missing tables and adds missing columns without dropping the original `artifacts` records. Existing encrypted dataset BLOBs remain intact during migration.

| Table | Purpose |
| --- | --- |
| `users` | Username, email, password hash, role, active state, failed count, lockout time, creation and last-login times. |
| `auth_attempts` | Account name, pseudonymized network reference, success flag, and timestamp. |
| `artifacts` | Dataset name/metadata, encrypted original bytes, encrypted transformed copies, classification, counts, owner, storage ID, and retention date. |
| `audit` | Actor, time, action, event type, safe detail, result, severity, and optional dataset reference. Legacy audit columns are retained. |
| `alerts` | Security event details, severity, status, event type, optional dataset, and resolution information. |
| `privacy_requests` | Educational request type, requester, note, status, and timestamp. |

The SQLite file contains sensitive metadata even though dataset contents are encrypted. It should be protected and backed up with the matching Fernet key.

---

## 7. Interface and source layout

| Path | Responsibility |
| --- | --- |
| `app.py` | Flask app, schema migration, authentication, scanners, encryption, authorization, event handling, and report routes. |
| `templates/` | Dashboard, login, discovery, protection, monitoring, audit, privacy, reports, admin, and error pages. |
| `static/style.css` | Dark navy/teal theme, layout, forms, cards, tables, and responsive breakpoints. |
| `static/app.js` | Chart.js creation, upload indicator, and table search interaction. |
| `tests/test_app.py` | Automated tests using isolated temporary databases and keys. |
| `requirements.txt` | Python package dependency ranges. |
| `README.md` | GitHub overview and quick start. |
| `aboutProject.md` | Course mapping, architecture, limitations, and viva material. |
| `manual.md` | Local run/demo steps, safe handling, and manual setup notes. |

The original route names `/scan`, `/vault`, `/alerts`, and `/report.csv` are preserved for compatibility with the upgraded navigation and screens.

---

## 8. CSI401 course and outcome mapping

| Course area | CyberShield Pro connection |
| --- | --- |
| Unit I: Big Data and Data Security Basics | Dataset discovery, PII/PHI indicators, sensitivity labels, minimization, encryption, audit, and alerts. |
| Unit II: Web Application Security | Flask request handling, CSRF, rate limiting, session settings, authorization, file checks, and safe error responses. OWASP ZAP remains an external lab activity. |
| Unit III: Compliance and Standards | PII/PHI concepts, privacy-by-design examples, retention flags, educational rights workflows, and simulated breach handling. No compliance status is claimed. |
| Unit IV: Data Security Technologies | Fernet storage, transformed datasets, key-recovery discussion, and data lifecycle actions. |
| Unit V: Guardium Data Protection | The project demonstrates audit/monitoring ideas at application level. IBM Guardium is not installed or integrated. |
| Unit VI: Monitoring Policies and Reporting | Database-backed alert queue, audit filters, export reports, security charts, and response notes. |
| CO1 and CO2 | Security terms and sensitivity labels are visible in the scan and protection workflow. |
| CO3 | Data privacy and protection are placed in a broad security context. |
| CO4 and CO5 | Students can compare application-level monitoring with Guardium concepts; no untested Guardium integration is claimed. |
| CO6 | Python implementation and synthetic-data tests demonstrate an applied industry-style workflow. |

---

## 9. Demonstration scenario

1. Sign in as an administrator and review dashboard counts/charts.
2. Register a normal user and demonstrate that admin pages are restricted.
3. Scan a small synthetic CSV with a name, email, phone, date, and health keyword.
4. Explain why the scanner reports a finding and why the label is only a heuristic.
5. Compare masked, pseudonymized, and minimized exports.
6. Decrypt a dataset through the authorized action and show the corresponding audit event.
7. Run the clearly labelled synthetic threat simulation and review its alert.
8. Resolve an alert with notes, filter the audit log, and download a report.
9. Show privacy request/retention examples and explain their educational scope.

Suggested synthetic CSV:

```csv
record_id,name,email,phone,dob,diagnosis
1,Alex Example,alex@example.test,+1-555-010-1234,2000-01-02,asthma
```

---

## 10. Tests and quality verification

The automated suite is run with:

```powershell
python -m unittest discover -s tests -v
```

Coverage includes registration/login, password strength, account lockout, admin/user permissions, CSRF rejection, dashboard and protected routes, CSV/XLSX uploads, detection and classification, encrypted storage and authorized decryption, masked/pseudonymized/minimized downloads, key-ring decrypt fallback, alert resolution, retention dates, audit filters, report routes, invalid extensions, oversized uploads, CSV formula escaping, security headers, and compatibility routes.

Tests use temporary databases and keys. A migration test confirms a legacy encrypted BLOB remains byte-for-byte unchanged.

---

## 11. Important limitations and responsible use

- Use synthetic or properly de-identified examples only. Do not upload real Aadhaar/national-ID, medical, payment, credential, or organization-confidential data.
- Pattern and column-name checks can miss sensitive data and can produce false positives. They are not a DLP engine or reliable automated legal classification.
- A health term match does not establish PHI status. Context and applicable law matter.
- The demo name pseudonym is deterministic and is not a secure tokenization service or proof of anonymity.
- Fernet encryption protects stored dataset content, but not every metadata field, application memory, database backup, or network connection.
- The local development key file is not a KMS. Losing the matching key can make encrypted records unrecoverable.
- Login rate limiting uses in-memory storage and is process-local. There is no MFA, password reset workflow, distributed limiter, or dedicated account recovery system.
- Retention dates are tracked; content is not automatically deleted.
- Privacy rights and breach actions are workflow simulations. The app does not contact regulators, fulfill legal requests, or provide legal advice.
- No IBM Guardium, QRadar, Splunk, GDPR, HIPAA, PCI DSS, SOX, or ISO certification/integration is included.
- The development server is intended for local demonstration. HTTPS deployment, a production WSGI server, managed secrets, hardened backups, audit tamper protection, and an independent security review remain outside project scope.
- Charts and web fonts use external CDNs and may not render when offline.

---

## 12. Future scope

### Security and deployment

- Deploy behind a production WSGI server and TLS-terminating reverse proxy with environment-specific secure cookies, host validation, persistent secret management, and hardened error logging.
- Add multi-factor authentication, safe password reset, account recovery, and administrative approval for role changes.
- Replace process-local rate limiting with persistent/shared storage and add monitoring for deployment health.
- Add audit integrity protection, centralized log forwarding, retention/rotation policy, and tested backup restoration.

### Data discovery and protection

- Add schema-aware and configurable detection rules through an admin UI, confidence scores, review/approval flow, and additional file formats.
- Expand classification policies to include business context, data owner, purpose, and impact rather than pattern matches alone.
- Replace deterministic name hashing with a managed tokenization service or keyed pseudonymization design appropriate to a controlled environment.
- Add key rotation tooling that re-encrypts records safely, verifies each record, preserves old keys until recovery checks pass, and maintains rollback capability.
- Add encrypted-at-source streaming for larger files and more granular dataset/field access permissions.

### Privacy, monitoring, and integrations

- Add reviewed retention execution with approval, deletion evidence, and recovery/hold workflow.
- Model privacy-request states and required approvals more fully while keeping the legal process under qualified human review.
- Add alert assignment, deduplication, escalation, event correlation, and dashboard filters.
- Integrate IBM Guardium, QRadar, or Splunk only in a provisioned environment, with credentials protected outside the repository and test evidence for each connector.
- Add optional OWASP ZAP scanning in an authorized isolated lab and document the findings and remediation.

All future features should be tested and described accurately. Integrations and certifications should not be claimed until they are actually implemented and verified.
