import csv
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openpyxl import Workbook

import app as cyber


class CyberShieldTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.old = (cyber.app.config.get("DATABASE"), cyber.app.config.get("KEY_PATH"), cyber.app.config.get("DEMO_SEED"), cyber.app.config.get("WTF_CSRF_ENABLED"))
        cyber.app.config.update(TESTING=True, DATABASE=str(self.root / "test.sqlite3"), KEY_PATH=str(self.root / "test.key"), DEMO_SEED=False, WTF_CSRF_ENABLED=False, SECRET_KEY="test-session-secret")
        cyber.limiter.reset()
        with patch.dict(os.environ, {"CYBERSHIELD_ADMIN_PASSWORD": "Admin-Test-Password!42", "CYBERSHIELD_FERNET_KEYS": ""}):
            with cyber.app.app_context():
                cyber.init_db()
        self.client = cyber.app.test_client()

    def tearDown(self):
        cyber.app.config.update(DATABASE=self.old[0], KEY_PATH=self.old[1], DEMO_SEED=self.old[2], WTF_CSRF_ENABLED=self.old[3])
        self.temp.cleanup()

    def login(self, username="admin", password="Admin-Test-Password!42"):
        return self.client.post("/login", data={"username": username, "password": password}, follow_redirects=True)

    def register_user(self):
        return self.client.post("/register", data={"username": "student1", "email": "student@example.test", "password": "Student-Pass-984!"}, follow_redirects=True)

    @staticmethod
    def csv_upload(name="people.csv"):
        content = ("name,email,phone,dob,national_id,card_number,diagnosis,salary\n"
                   "Taylor Quinn,taylor@example.test,+1-555-010-1122,1994-04-03,123-45-6789,4111111111111111,asthma treatment,70000\n")
        return {"dataset": (io.BytesIO(content.encode()), name)}

    def test_migration_preserves_legacy_encrypted_row_and_ciphertext(self):
        db_path = self.root / "legacy.sqlite3"
        key_path = self.root / "legacy.key"
        key = cyber.Fernet.generate_key()
        cipher = cyber.Fernet(key)
        raw = b"name,email\nSynthetic Person,person@example.test\n"
        original_ciphertext = cipher.encrypt(raw)
        with sqlite3_context(db_path) as conn:
            conn.executescript("CREATE TABLE artifacts(id INTEGER PRIMARY KEY,name TEXT NOT NULL,classification TEXT NOT NULL,records INTEGER NOT NULL,findings INTEGER NOT NULL,created TEXT NOT NULL,encrypted BLOB NOT NULL); CREATE TABLE audit(id INTEGER PRIMARY KEY,time TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL,severity TEXT NOT NULL); CREATE TABLE alerts(id INTEGER PRIMARY KEY,time TEXT NOT NULL,title TEXT NOT NULL,detail TEXT NOT NULL,severity TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Open');")
            conn.execute("INSERT INTO artifacts VALUES(1,?,?,?,?,?,?)", ("legacy.csv", "PII", 1, 1, "2024-01-01 UTC", original_ciphertext))
        key_path.write_bytes(key)
        cyber.app.config.update(DATABASE=str(db_path), KEY_PATH=str(key_path), DEMO_SEED=False)
        with cyber.app.app_context():
            cyber.init_db()
            with cyber.db() as conn:
                row = conn.execute("SELECT * FROM artifacts WHERE id=1").fetchone()
                self.assertEqual(row["encrypted"], original_ciphertext)
                self.assertEqual(cipher.decrypt(row["encrypted"]), raw)
                self.assertTrue(row["storage_id"])

    def test_registration_login_roles_and_admin_guard(self):
        self.assertEqual(self.register_user().status_code, 200)
        self.client.post("/logout", data={})
        self.login("student1", "Student-Pass-984!")
        self.assertEqual(self.client.get("/admin").status_code, 403)
        self.client.post("/logout", data={})
        self.login()
        self.assertEqual(self.client.get("/admin").status_code, 200)

    def test_weak_password_and_duplicate_account_rejected(self):
        response = self.client.post("/register", data={"username": "weakuser", "email": "weak@example.test", "password": "weak"}, follow_redirects=True)
        self.assertIn(b"at least 12 characters", response.data)
        self.register_user()
        duplicate = self.client.post("/register", data={"username": "student1", "email": "other@example.test", "password": "Student-Pass-984!"}, follow_redirects=True)
        self.assertIn(b"already registered", duplicate.data)

    def test_lockout_after_repeated_bad_passwords(self):
        for _ in range(cyber.LOCKOUT_THRESHOLD):
            self.client.post("/login", data={"username": "admin", "password": "wrong-password"})
        with cyber.app.app_context(), cyber.db() as conn:
            user = conn.execute("SELECT failed_count,locked_until FROM users WHERE username='admin'").fetchone()
            self.assertEqual(user["failed_count"], 0)
            self.assertTrue(user["locked_until"])
            self.assertGreater(conn.execute("SELECT COUNT(*) FROM alerts WHERE event_type='authentication'").fetchone()[0], 0)

    def test_csv_scan_masking_encryption_and_exports(self):
        self.login()
        response = self.client.post("/discover", data=self.csv_upload(), content_type="multipart/form-data", follow_redirects=True)
        self.assertEqual(response.status_code, 200, response.location)
        self.assertIn(b"National ID-shaped value", response.data)
        self.assertIn(b"PHI", response.data)
        with cyber.app.app_context(), cyber.db() as conn:
            item = conn.execute("SELECT * FROM artifacts ORDER BY id DESC LIMIT 1").fetchone()
            self.assertEqual(item["classification"], "Restricted")
            self.assertNotIn(b"taylor@example.test", bytes(item["encrypted"]))
            self.assertIn("email", item["findings_json"])
            storage_id = item["storage_id"]
        masked = self.client.post(f"/dataset/{storage_id}/download/masked")
        self.assertEqual(masked.status_code, 200)
        self.assertNotIn(b"taylor@example.test", masked.data)
        self.assertIn("t•••@example.test".encode("utf-8"), masked.data)
        pseudonymized = self.client.post(f"/dataset/{storage_id}/download/pseudonymized")
        self.assertIn(b"Person-", pseudonymized.data)
        self.assertNotIn(b"Taylor Quinn", pseudonymized.data)
        minimized = self.client.post(f"/dataset/{storage_id}/download/minimized")
        self.assertIn(b"[REMOVED]", minimized.data)
        original = self.client.post(f"/dataset/{storage_id}/download/original")
        self.assertIn(b"taylor@example.test", original.data)
        decrypted_view = self.client.post(f"/dataset/{storage_id}/decrypt")
        self.assertEqual(decrypted_view.status_code, 200)
        self.assertIn(b"taylor@example.test", decrypted_view.data)
        with cyber.app.app_context(), cyber.db() as conn:
            audit_types = {r[0] for r in conn.execute("SELECT event_type FROM audit")}
            self.assertIn("data_export", audit_types)

    def test_xlsx_upload_and_invalid_extension(self):
        self.login()
        book = Workbook()
        sheet = book.active
        sheet.append(["name", "email"])
        sheet.append(["Jamie Example", "jamie@example.test"])
        stream = io.BytesIO()
        book.save(stream)
        response = self.client.post("/discover", data={"dataset": (io.BytesIO(stream.getvalue()), "records.xlsx")}, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Name field", response.data)
        self.assertNotIn(b"Jamie", response.data)
        with cyber.app.app_context(), cyber.db() as conn:
            item = conn.execute("SELECT storage_id FROM artifacts ORDER BY id DESC LIMIT 1").fetchone()
            storage_id = item["storage_id"]
        original = self.client.post(f"/dataset/{storage_id}/download/original")
        self.assertTrue(original.data.startswith(b"PK"))
        self.assertIn(".xlsx", original.headers["Content-Disposition"])
        decrypted = self.client.post(f"/dataset/{storage_id}/decrypt")
        self.assertIn(b"name,email", decrypted.data)
        response = self.client.post("/discover", data={"dataset": (io.BytesIO(b"x"), "payload.exe")}, content_type="multipart/form-data", follow_redirects=True)
        self.assertIn(b"Only .csv, .txt, and .xlsx", response.data)

    def test_oversized_upload_is_rejected_and_csv_formula_values_are_escaped(self):
        self.login()
        too_big = self.client.post("/discover", data={"dataset": (io.BytesIO(b"x" * (cyber.MAX_UPLOAD_BYTES + 1)), "large.csv")}, content_type="multipart/form-data")
        self.assertEqual(too_big.status_code, 303)
        self.assertTrue(cyber.csv_safe("=1+1").startswith("'"))
        self.assertEqual(cyber.csv_safe("ordinary value"), "ordinary value")

    def test_protected_pages_render_and_admin_exports_are_restricted(self):
        self.register_user()
        self.client.post("/logout", data={})
        self.login("student1", "Student-Pass-984!")
        for path in ("/", "/discover", "/protection", "/privacy", "/monitoring", "/audit", "/reports"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        self.assertEqual(self.client.get("/reports/audit.csv").status_code, 403)
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_alert_resolution_audit_filters_and_reports(self):
        self.login()
        self.client.post("/discover", data=self.csv_upload(), content_type="multipart/form-data")
        with cyber.app.app_context(), cyber.db() as conn:
            alert_id = conn.execute("SELECT id FROM alerts ORDER BY id DESC LIMIT 1").fetchone()[0]
            storage_id = conn.execute("SELECT storage_id FROM artifacts ORDER BY id DESC LIMIT 1").fetchone()[0]
        retention = self.client.post(f"/dataset/{storage_id}/retention", data={"retention_until": "2030-01-01"}, follow_redirects=True)
        self.assertIn(b"Retention date updated", retention.data)
        with cyber.app.app_context(), cyber.db() as conn:
            self.assertTrue(conn.execute("SELECT retention_until FROM artifacts WHERE storage_id=?", (storage_id,)).fetchone()[0].startswith("2030-01-01"))
        response = self.client.post(f"/alerts/{alert_id}/resolve", data={"notes": "Synthetic review complete"}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Synthetic review complete", response.data)
        self.assertEqual(self.client.get("/audit?activity=data_discovery").status_code, 200)
        self.assertEqual(self.client.get("/reports/inventory.csv").status_code, 200)
        self.assertEqual(self.client.get("/reports/privacy.txt").status_code, 200)
        self.client.post("/logout", data={})
        self.login()
        self.assertEqual(self.client.get("/reports/audit.csv").status_code, 200)
        self.assertEqual(self.client.get("/reports/incidents.csv").status_code, 200)

    def test_simulation_and_dashboard_database_counts(self):
        self.login()
        response = self.client.post("/simulate", data={}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        dashboard = self.client.get("/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Security events", dashboard.data)
        with cyber.app.app_context(), cyber.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM auth_attempts WHERE username='synthetic-demo'").fetchone()[0], 5)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='Critical'").fetchone()[0], 1)

    def test_authentication_required_and_security_headers(self):
        response = self.client.get("/protection")
        self.assertEqual(response.status_code, 302)
        self.assertIn("X-Content-Type-Options", response.headers)
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")

    def test_legacy_routes_and_paste_scan_are_preserved(self):
        self.login()
        for path in ("/scan", "/vault", "/alerts", "/report.csv"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
        response = self.client.post("/scan", data={"dataset_name": "pasted.csv", "dataset_text": "name,email\nAlex Example,alex@example.test\n"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Email address", response.data)

    def test_csrf_rejects_unprotected_post(self):
        cyber.app.config["WTF_CSRF_ENABLED"] = True
        client = cyber.app.test_client()
        response = client.post("/login", data={"username": "admin", "password": "Admin-Test-Password!42"})
        self.assertEqual(response.status_code, 400)

    def test_key_ring_encrypts_with_primary_and_reads_previous_key(self):
        with cyber.app.app_context():
            old_key = Path(cyber.app.config["KEY_PATH"]).read_bytes()
            old_ciphertext = cyber.Fernet(old_key).encrypt(b"legacy protected bytes")
            new_key = cyber.Fernet.generate_key()
            with patch.dict(os.environ, {"CYBERSHIELD_FERNET_KEYS": new_key.decode()}):
                ring = cyber.keyring()
                self.assertEqual(ring.decrypt(old_ciphertext), b"legacy protected bytes")
                new_ciphertext = ring.encrypt(b"new protected bytes")
                self.assertEqual(cyber.Fernet(new_key).decrypt(new_ciphertext), b"new protected bytes")


class sqlite3_context:
    def __init__(self, path):
        import sqlite3
        self.conn = sqlite3.connect(path)
    def __enter__(self): return self.conn
    def __exit__(self, *_): self.conn.commit(); self.conn.close()


if __name__ == "__main__":
    unittest.main()

