# CyberShield Pro — quick manual checklist

Most setup and testing is already implemented. Follow these steps to run and demonstrate the project.

## 1. Install and start (Windows PowerShell in VS Code)

Open the CyberShield project folder in VS Code and run:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:CYBERSHIELD_SESSION_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
python app.py
```

Keep the terminal open while using the app. Visit **http://127.0.0.1:5000**.

For a new database, the first request creates an admin if needed and prints a one-time random password in the running terminal. Save it privately. If an admin already exists, its password is not reset. Do not delete the database or key to fix a login issue.

If activation is blocked by PowerShell policy, run without activating the venv:

```powershell
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:CYBERSHIELD_SESSION_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
& .\.venv\Scripts\python.exe app.py
```

## 2. Protect the existing encrypted data

Before moving or sharing the project, copy `cybershield.db` and `.fernet.key` to a private backup location and keep those two files together. They contain the existing vault and its recovery key. Never upload them to GitHub or send them to classmates. The key is not recoverable from the database.

Do not delete `.fernet.key` or regenerate it. If you later configure `CYBERSHIELD_FERNET_KEYS`, retain the original local key as a fallback until you have verified every old record can still be decrypted.

## 3. Quick classroom demo

1. Sign in as the admin and review the live dashboard counts and charts.
2. Open **Data Discovery**. Upload a synthetic CSV or paste data like this:

   ```csv
   record_id,name,email,phone,dob,diagnosis
   1,Alex Example,alex@example.test,+1-555-010-1234,2000-01-02,asthma
   ```

3. Review the findings, sensitivity labels, risk, and masked examples.
4. Open **Data Protection**. Download a masked, pseudonymized, or minimized copy. Use **Decrypt** only to show the explicitly audited preview.
5. Open **Security Monitoring** and run the labelled synthetic threat simulation. Resolve its alert and add a short resolution note.
6. Review **Audit Trail**, **Privacy & GDPR**, **Reports**, and **Admin Panel**.
7. Register a second account to demonstrate normal-user access restrictions.

Use synthetic data only. Do not use real Aadhaar/national ID, medical, payment, or private organization records.

## 4. Run the automated tests

In a second terminal, from the project root:

```powershell
python -m unittest discover -s tests -v
```

Tests use temporary databases and do not change the application's existing database. Latest local run: **14 tests passed**.

## 5. Optional detection-rule configuration

Stop the application, set custom field-name fragments, and restart:

```powershell
$env:CYBERSHIELD_CUSTOM_SENSITIVE_FIELDS = 'salary,bank_account,passport,student_id'
python app.py
```

These are column-name hints, not proof that a value is legally sensitive. Review the scan output manually.

## 6. Optional encryption key ring

Generate a key in a secure local terminal:

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Keep the generated value private. If configuring a new key alongside the current local key, set `CYBERSHIELD_FERNET_KEYS` to `new-key,old-key` (comma-separated, newest first) and retain both keys in protected backup. This allows new data to use the first key while old data can still be decrypted. Never replace or discard the old key until recovery is verified. Key rotation is intentionally a manual environment configuration; there is no in-app rotation button.

## 7. What still needs a human

- Keep the database and matching key in a private backup location.
- Set a private, persistent `CYBERSHIELD_SESSION_KEY` before sharing the app beyond localhost. The example above is only for a local demo.
- Choose and protect the admin password. If an admin is already in the database, password reset must be performed through a deliberate, secure administrative process; there is no password-reset UI.
- Decide which custom field labels fit your synthetic dataset and review every classification.
- Capture the requested screenshots in `aboutProject.md` after launching the app.
- If presenting from a computer without internet, Chart.js and web fonts may not load because they use CDNs; the application itself remains local.

## 8. Scope that is intentionally not implemented

This is not a blocker for the classroom demo. The project does not include production deployment hardening, a cloud KMS, automated key re-encryption/rotation, MFA, automatic retention deletion, real breach notification, legal compliance certification, IBM Guardium, QRadar, or Splunk. Do not claim these integrations or certifications during presentation.


