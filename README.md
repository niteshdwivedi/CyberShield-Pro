# CyberShield Pro

**Smart Big Data Security & Threat Monitoring Platform** — a Flask and SQLite teaching application for CSI401 Big Data Security.

CyberShield Pro demonstrates authentication and roles, CSV/Excel data discovery, sensitive-field classification, masked and minimized exports, Fernet encryption, security alerts, audit reporting, and privacy workflows. Use synthetic data only.

## Run locally (Windows PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:CYBERSHIELD_SESSION_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
python app.py
```

Open `http://127.0.0.1:5000`. A new local database creates an `admin` account and prints its one-time random password in the terminal. Existing admin passwords are not reset.

## Main areas

- **Dashboard:** database-backed counts, activity, alerts, and Chart.js charts.
- **Data Discovery:** CSV/XLSX scans, configurable field hints, sensitivity/risk findings, and masked examples.
- **Data Protection:** encrypted vault, authorized decryption, masked, pseudonymized, and minimized downloads.
- **Security Monitoring:** audit-driven alerts, resolution notes, and clearly labelled synthetic threat simulation.
- **Privacy & GDPR:** educational rights-request workflows, data-minimization examples, and retention flags.
- **Admin and Reports:** user roles, activity, dataset inventory, and downloadable reports.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Important

This is an educational localhost prototype, not a production-secure system or legal compliance certification. Do not upload real personal, health, national-ID, or payment data. Back up `cybershield.db` together with its matching `.fernet.key`; never commit either file. See [aboutProject.md](aboutProject.md) for architecture, limitations, syllabus mapping, and viva questions, and [manual.md](manual.md) for the walkthrough and key-recovery notes.
