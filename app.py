"""CyberShield Pro: local-first CSI401 data security teaching platform."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from functools import wraps
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from flask import (Flask, Response, abort, current_app, flash, g, make_response,
                   redirect, render_template, request, send_file, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf import FlaskForm, CSRFProtect
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Length

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "cybershield.db"
DEFAULT_KEY_PATH = BASE_DIR / ".fernet.key"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_ROWS = 10_000
LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 10

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("CYBERSHIELD_SESSION_KEY") or secrets.token_urlsafe(48),
    DATABASE=str(DEFAULT_DB_PATH),
    KEY_PATH=str(DEFAULT_KEY_PATH),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("CYBERSHIELD_HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    WTF_CSRF_TIME_LIMIT=3600,
    DEMO_SEED=True,
    CUSTOM_SENSITIVE_KEYWORDS=[item.strip().casefold() for item in os.environ.get("CYBERSHIELD_CUSTOM_SENSITIVE_FIELDS", "salary,bank_account,passport").split(",") if item.strip()],
    ALLOWED_EXTENSIONS={"csv", "xlsx", "txt"},
)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=[], storage_uri="memory://")

EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d .()/-]{7,}\d)(?!\w)")
ID_RE = re.compile(r"\b\d{3}[- ]?\d{2}[- ]?\d{4}\b")
DATE_RE = re.compile(r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4})\b")
HEALTH_RE = re.compile(r"\b(?:diagnosis|patient|prescription|medical record|blood type|treatment|asthma|diabetes|medication)\b", re.I)
SENSITIVITY_ORDER = {"Public": 0, "PII": 1, "Confidential": 2, "PHI": 3, "Restricted": 4}


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(max=80)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=256)])
    submit = SubmitField("Sign in")


class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(min=3, max=40)])
    email = StringField("Email", validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=256)])
    submit = SubmitField("Create account")


class AlertForm(FlaskForm):
    notes = StringField("Resolution notes", validators=[Length(max=500)])
    submit = SubmitField("Resolve")


@contextmanager
def db():
    conn = sqlite3.connect(current_app.config["DATABASE"], timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _columns(conn, table):
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}


def _add_columns(conn, table, definitions):
    existing = _columns(conn, table)
    for name, definition in definitions.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def init_db():
    """Create new tables and add compatible columns without replacing existing records."""
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
          email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1, failed_count INTEGER NOT NULL DEFAULT 0,
          locked_until TEXT, last_login TEXT
        );
        CREATE TABLE IF NOT EXISTS auth_attempts (
          id INTEGER PRIMARY KEY, username TEXT NOT NULL, ip TEXT NOT NULL,
          success INTEGER NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS privacy_requests (
          id INTEGER PRIMARY KEY, user_id INTEGER, request_type TEXT NOT NULL,
          notes TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open', created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS artifacts (
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, classification TEXT NOT NULL,
          records INTEGER NOT NULL, findings INTEGER NOT NULL, created TEXT NOT NULL,
          encrypted BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit (
          id INTEGER PRIMARY KEY, time TEXT NOT NULL, action TEXT NOT NULL,
          detail TEXT NOT NULL, severity TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alerts (
          id INTEGER PRIMARY KEY, time TEXT NOT NULL, title TEXT NOT NULL,
          detail TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open'
        );
        """)
        _add_columns(conn, "artifacts", {
            "storage_id": "TEXT", "owner_id": "INTEGER", "original_ext": "TEXT NOT NULL DEFAULT 'csv'",
            "findings_json": "TEXT NOT NULL DEFAULT '[]'", "masked_content": "BLOB",
            "pseudonymized_content": "BLOB", "minimized_content": "BLOB", "retention_until": "TEXT",
        })
        _add_columns(conn, "audit", {"user_id": "INTEGER", "event_type": "TEXT NOT NULL DEFAULT 'system'", "dataset_id": "INTEGER", "result": "TEXT NOT NULL DEFAULT 'success'"})
        _add_columns(conn, "alerts", {"event_type": "TEXT NOT NULL DEFAULT 'security'", "resolution_notes": "TEXT", "resolved_by": "INTEGER", "dataset_id": "INTEGER"})
        conn.execute("UPDATE artifacts SET classification='Restricted' WHERE classification LIKE 'Restricted%' AND classification NOT IN ('Restricted','Restricted · PHI + PII')")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_time ON audit(time)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_status ON alerts(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_auth_user ON auth_attempts(username,created_at)")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_artifact_storage ON artifacts(storage_id) WHERE storage_id IS NOT NULL")
        # Backfill identifiers for legacy encrypted records; never read or rewrite their ciphertext.
        for row in conn.execute("SELECT id FROM artifacts WHERE storage_id IS NULL"):
            conn.execute("UPDATE artifacts SET storage_id=?, original_ext=CASE WHEN lower(name) LIKE '%.xlsx' THEN 'xlsx' ELSE 'csv' END WHERE id=?", (secrets.token_urlsafe(18), row["id"]))
        _ensure_encryption_key(conn)
        if current_app.config.get("DEMO_SEED") and conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0] == 0:
            _seed_demo(conn)
        if conn.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0] == 0:
            _bootstrap_admin(conn)


def _configured_keys():
    configured = os.environ.get("CYBERSHIELD_FERNET_KEYS", "").strip()
    return [key.strip().encode("ascii") for key in configured.split(",") if key.strip()]


def _ensure_encryption_key(conn):
    key_path = Path(current_app.config["KEY_PATH"])
    if _configured_keys() or key_path.exists():
        return
    if conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]:
        raise RuntimeError("Encrypted datasets exist, but no Fernet key was found. Restore the original key or configure CYBERSHIELD_FERNET_KEYS; refusing to replace it.")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive create avoids replacing a key created concurrently by another worker.
    try:
        with key_path.open("xb") as key_file:
            key_file.write(Fernet.generate_key())
    except FileExistsError:
        pass


def keyring():
    keys = _configured_keys()
    key_path = Path(current_app.config["KEY_PATH"])
    if key_path.exists():
        local_key = key_path.read_bytes().strip()
        if local_key not in keys:
            keys.append(local_key)
    if not keys:
        raise RuntimeError("No Fernet key is available. Set CYBERSHIELD_FERNET_KEYS or restore the development key file.")
    try:
        return MultiFernet([Fernet(key) for key in keys])
    except (ValueError, TypeError) as exc:
        raise RuntimeError("CYBERSHIELD_FERNET_KEYS contains an invalid Fernet key.") from exc


def _seed_demo(conn):
    sample = "record_id,name,email,phone,diagnosis\n1,Avery Chen,avery@example.test,+1-555-010-1122,asthma treatment\n2,Jordan Lee,jordan@example.test,+1-555-010-2233,annual checkup\n"
    token = keyring().encrypt(sample.encode())
    conn.execute("INSERT INTO artifacts(name,classification,records,findings,created,encrypted,storage_id,original_ext) VALUES(?,?,?,?,?,?,?,?)", ("sample_patient_records.csv", "Restricted · PHI + PII", 2, 6, now(), token, secrets.token_urlsafe(18), "csv"))
    conn.execute("INSERT INTO audit(time,action,detail,severity,event_type,result) VALUES(?,?,?,?,?,?)", (now(), "System ready", "Synthetic sample dataset initialized", "Info", "system", "success"))
    conn.execute("INSERT INTO alerts(time,title,detail,severity,event_type) VALUES(?,?,?,?,?)", (now(), "Sensitive data detected", "Sample patient file contains health indicators and contact details.", "High", "data_discovery"))


def _bootstrap_admin(conn):
    password = os.environ.get("CYBERSHIELD_ADMIN_PASSWORD")
    generated = not password
    if not password:
        password = secrets.token_urlsafe(16) + "A1!"
    if password_errors(password):
        raise RuntimeError("CYBERSHIELD_ADMIN_PASSWORD must satisfy the same 12-character strength rules as registered passwords.")
    if generated:
        print("CyberShield Pro first-run admin account: username=admin; password=" + password)
        print("Save this password now. It is not stored in plaintext and cannot be shown again.")
    conn.execute("INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)", ("admin", "admin@localhost.test", generate_password_hash(password), "admin", now()))


def password_errors(password):
    errors = []
    if len(password) < 12: errors.append("Use at least 12 characters.")
    if not re.search(r"[a-z]", password): errors.append("Add a lowercase letter.")
    if not re.search(r"[A-Z]", password): errors.append("Add an uppercase letter.")
    if not re.search(r"\d", password): errors.append("Add a number.")
    if not re.search(r"[^A-Za-z0-9]", password): errors.append("Add a symbol.")
    return errors


def audit(action, event_type="system", detail="", result="success", severity="Info", dataset_id=None, user_id=None):
    safe_detail = str(detail)[:500]
    with db() as conn:
        conn.execute("INSERT INTO audit(time,action,detail,severity,user_id,event_type,dataset_id,result) VALUES(?,?,?,?,?,?,?,?)", (now(), action[:100], safe_detail, severity, user_id if user_id is not None else session.get("user_id"), event_type[:60], dataset_id, result[:30]))


def create_alert(title, detail, severity="Medium", event_type="security", dataset_id=None):
    with db() as conn:
        cur = conn.execute("INSERT INTO alerts(time,title,detail,severity,status,event_type,dataset_id) VALUES(?,?,?,?,'Open',?,?)", (now(), title[:160], detail[:500], severity, event_type[:60], dataset_id))
        return cur.lastrowid


def require_login(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            audit("Unauthorized route access", "access_control", f"Access to {request.path}", "denied", "Medium", user_id=None)
            create_alert("Unauthorized route access", "An unauthenticated session requested a protected page.", "Medium", "access_control")
            flash("Sign in to access that page.", "error")
            return redirect(url_for("login", next=request.path))
        with db() as conn:
            user = conn.execute("SELECT id,username,email,role,active FROM users WHERE id=?", (session["user_id"],)).fetchone()
        if not user or not user["active"]:
            session.clear()
            return redirect(url_for("login"))
        g.user = user
        return fn(*args, **kwargs)
    return wrapped


def require_admin(fn):
    @wraps(fn)
    @require_login
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            audit("Admin access denied", "access_control", f"User {g.user['id']} denied access to {request.path}", "denied", "High")
            create_alert("Unauthorized admin access", "A normal user attempted to access an admin-only resource.", "High", "access_control")
            abort(403)
        return fn(*args, **kwargs)
    return wrapped


def csv_safe(value):
    value = "" if value is None else str(value)
    if value.lstrip(" \t\r\n")[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def mask_value(value, kind):
    value = str(value)
    digits = re.sub(r"\D", "", value)
    if kind == "email":
        local, _, domain = value.partition("@")
        return (local[:1] + "•••@" + domain) if domain else "[REDACTED]"
    if kind == "phone": return "•••-•••-" + digits[-4:] if digits else "[REDACTED]"
    if kind in ("id", "card"): return "••••-••••-" + digits[-4:] if digits else "[REDACTED]"
    if kind == "name": return "Person-" + hashlib.sha256(value.casefold().encode()).hexdigest()[:8]
    if kind == "date": return "[DATE REDACTED]"
    return "[SENSITIVE REDACTED]"


def _card_valid(value):
    digits = re.sub(r"\D", "", str(value))
    if not 13 <= len(digits) <= 19: return False
    total = 0
    for i, char in enumerate(reversed(digits)):
        n = int(char)
        if i % 2:
            n *= 2
            if n > 9: n -= 9
        total += n
    return total % 10 == 0


def _parse_data(raw, filename):
    ext = Path(filename).suffix.casefold()
    if ext in (".csv", ".txt"):
        text = raw.decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(text)))
        if not rows: raise ValueError("The CSV file is empty.")
        headers = [str(h).strip() or f"column_{i+1}" for i, h in enumerate(rows[0])]
        if len(headers) > 200: raise ValueError("The dataset has too many columns (maximum 200).")
        if len(rows) - 1 > MAX_ROWS: raise ValueError(f"Maximum {MAX_ROWS} data rows are supported per scan.")
        data = [dict(zip(headers, row)) for row in rows[1:]]
        return headers, data
    if ext == ".xlsx":
        workbook = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        sheet = workbook.active
        values = sheet.iter_rows(values_only=True)
        first = next(values, None)
        if first is None: raise ValueError("The Excel worksheet is empty.")
        headers = [str(v).strip() if v is not None and str(v).strip() else f"column_{i+1}" for i, v in enumerate(first)]
        if len(headers) > 200: raise ValueError("The dataset has too many columns (maximum 200).")
        data = []
        for row in values:
            if not any(v is not None for v in row): continue
            if len(data) >= MAX_ROWS: raise ValueError(f"Maximum {MAX_ROWS} data rows are supported per scan.")
            data.append(dict(zip(headers, row)))
        workbook.close()
        return headers, data
    raise ValueError("Only .csv, .txt, and .xlsx files are supported.")


def scan_rows(headers, rows):
    findings = []
    sensitive_map = {}
    custom = [str(k).casefold() for k in current_app.config.get("CUSTOM_SENSITIVE_KEYWORDS", [])]
    for header in headers:
        values = [row.get(header) for row in rows if row.get(header) not in (None, "")]
        header_lower = header.casefold()
        tests = []
        if "email" in header_lower: tests.append(("Email address", "PII", "email", lambda v: bool(EMAIL_RE.search(str(v)))))
        if any(k in header_lower for k in ("phone", "mobile", "tel")): tests.append(("Mobile number", "PII", "phone", lambda v: bool(PHONE_RE.search(str(v)))))
        if "name" in header_lower: tests.append(("Name field", "PII", "name", lambda v: bool(str(v).strip())))
        if any(k in header_lower for k in ("national_id", "national id", "ssn", "aadhaar", "aadhar", "government_id")): tests.append(("National ID-shaped value", "Restricted", "id", lambda v: bool(ID_RE.search(str(v)))))
        if any(k in header_lower for k in ("dob", "birth", "date_of_birth")): tests.append(("Date of birth", "PII", "date", lambda v: bool(str(v).strip())))
        if any(k in header_lower for k in ("card", "credit", "payment")): tests.append(("Payment-card-shaped value", "Restricted", "card", lambda v: _card_valid(v)))
        if any(k in header_lower for k in ("diagnosis", "health", "medical", "patient", "prescription", "treatment")): tests.append(("Health-related field", "PHI", "health", lambda v: bool(str(v).strip())))
        if any(k in header_lower for k in custom): tests.append(("Configured sensitive field", "Confidential", "custom", lambda v: bool(str(v).strip())))
        # Content-based checks also run when a column name is generic.
        tests.extend([
            ("Email address", "PII", "email", lambda v: bool(EMAIL_RE.search(str(v)))),
            ("Mobile number", "PII", "phone", lambda v: bool(PHONE_RE.fullmatch(str(v).strip()))),
            ("National ID-shaped value", "Restricted", "id", lambda v: bool(ID_RE.fullmatch(str(v).strip()))),
            ("Date pattern", "PII", "date", lambda v: bool(DATE_RE.fullmatch(str(v).strip()))),
            ("Payment-card-shaped value", "Restricted", "card", lambda v: _card_valid(v)),
            ("Health keyword", "PHI", "health", lambda v: bool(HEALTH_RE.search(str(v)))),
        ])
        seen = set()
        for label, sensitivity, kind, test in tests:
            matched = [str(v) for v in values if test(v)]
            if not matched: continue
            key = (header, label)
            if key in seen: continue
            seen.add(key)
            findings.append({"field": header, "label": label, "sensitivity": sensitivity, "risk": "Critical" if sensitivity in ("Restricted", "PHI") else "High" if sensitivity in ("PII", "Confidential") else "Low", "count": len(matched), "examples": [mask_value(v, kind) for v in list(dict.fromkeys(matched))[:3]], "kind": kind})
            sensitive_map.setdefault(header, kind)
    return findings, sensitive_map


def serialize_rows(headers, rows, sensitive_map, mode="masked"):
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=headers, extrasaction="ignore")
    writer.writeheader()
    for index, row in enumerate(rows):
        cleaned = {}
        for header in headers:
            value = row.get(header, "")
            kind = sensitive_map.get(header)
            if mode == "minimized" and kind:
                cleaned[header] = "[REMOVED]"
            elif mode == "pseudonymized" and kind == "name":
                cleaned[header] = mask_value(value, "name")
            elif kind:
                cleaned[header] = mask_value(value, kind)
            else:
                cleaned[header] = value
        writer.writerow(cleaned)
    return out.getvalue().encode("utf-8")


def classification_for(findings):
    if not findings: return "Public"
    labels = [f["sensitivity"] for f in findings]
    return max(labels, key=lambda label: SENSITIVITY_ORDER.get(label, 0))


def get_owned_dataset(storage_id, allow_admin=True):
    with db() as conn:
        item = conn.execute("SELECT * FROM artifacts WHERE storage_id=?", (storage_id,)).fetchone()
    if not item: abort(404)
    if item["owner_id"] != g.user["id"] and not (allow_admin and g.user["role"] == "admin"):
        audit("Dataset access denied", "access_control", "Cross-user dataset access denied", "denied", "High", user_id=g.user["id"])
        abort(403)
    return item


def decrypt_artifact(item):
    return keyring().decrypt(item["encrypted"])


@app.before_request
def prepare_request():
    init_db()
    g.user = None
    if session.get("user_id"):
        with db() as conn:
            g.user = conn.execute("SELECT id,username,email,role,active FROM users WHERE id=?", (session["user_id"],)).fetchone()
        if not g.user or not g.user["active"]:
            session.clear()
            g.user = None


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Cache-Control"] = "no-store" if request.endpoint in ("decrypt", "download_original") else "private, no-cache"
    return response


@app.context_processor
def shared_context():
    open_count = 0
    if g.get("user"):
        with db() as conn:
            open_count = conn.execute("SELECT COUNT(*) FROM alerts WHERE status='Open'").fetchone()[0]
    return {"year": datetime.now().year, "current_user": g.get("user"), "open_alert_count": open_count}


@app.errorhandler(413)
def too_large(_error):
    flash("File is too large. Maximum allowed size is 5 MB.", "error")
    return redirect(url_for("discover")), 303


@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="You do not have permission to access this resource."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message="The requested page or dataset was not found."), 404


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per 5 minutes")
def login():
    if session.get("user_id"): return redirect(url_for("index"))
    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        remote = get_remote_address() or "unknown"
        ip = hashlib.sha256((current_app.config["SECRET_KEY"] + remote).encode()).hexdigest()[:20]
        lockout_triggered = False
        with db() as conn:
            user = conn.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
            locked = user and user["locked_until"] and user["locked_until"] > now()
            valid = bool(user and user["active"] and not locked and check_password_hash(user["password_hash"], form.password.data))
            conn.execute("INSERT INTO auth_attempts(username,ip,success,created_at) VALUES(?,?,?,?)", (username[:80], ip[:64], int(valid), now()))
            if valid:
                conn.execute("UPDATE users SET failed_count=0,locked_until=NULL,last_login=? WHERE id=?", (now(), user["id"]))
            elif user and not locked:
                attempts = user["failed_count"] + 1
                locked_until = (datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S UTC") if attempts >= LOCKOUT_THRESHOLD else None
                conn.execute("UPDATE users SET failed_count=?,locked_until=? WHERE id=?", (0 if locked_until else attempts, locked_until, user["id"]))
            cutoff = (datetime.now(timezone.utc) - timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S UTC")
            recent_failures = conn.execute("SELECT COUNT(*) FROM auth_attempts WHERE username=? COLLATE NOCASE AND success=0 AND created_at>=?", (username[:80], cutoff)).fetchone()[0]
            lockout_triggered = not valid and recent_failures == LOCKOUT_THRESHOLD
        if valid:
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            audit("Login successful", "authentication", "Password authentication succeeded", user_id=user["id"])
            return redirect(url_for("index"))
        audit("Login failed", "authentication", "Password authentication failed; credentials excluded from audit", "denied", "Medium", user_id=user["id"] if user else None)
        if lockout_triggered:
            create_alert("Repeated authentication failures", "An account reached the failed-login lockout threshold.", "High", "authentication")
        flash("Sign-in failed. Check the account details or wait for the temporary lockout to expire.", "error")
    return render_template("auth.html", form=form, mode="login")


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour")
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        username, email, password = form.username.data.strip(), form.email.data.strip().lower(), form.password.data
        errors = password_errors(password)
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", username): errors.append("Username must be 3-40 letters, numbers, dots, underscores, or hyphens.")
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email): errors.append("Enter a valid email address.")
        if errors:
            for error in errors: flash(error, "error")
        else:
            try:
                with db() as conn:
                    cur = conn.execute("INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)", (username, email, generate_password_hash(password), "user", now()))
                    user_id = cur.lastrowid
                audit("User registered", "authentication", "New normal user account created", user_id=user_id)
                flash("Account created. Sign in to continue.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username or email is already registered.", "error")
    return render_template("auth.html", form=form, mode="register")


@app.route("/logout", methods=["POST"])
@require_login
def logout():
    user_id = g.user["id"]
    audit("Logout", "authentication", "User signed out", user_id=user_id)
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("login"))


@app.route("/")
@require_login
def index():
    with db() as conn:
        stats = {
            "users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "datasets": conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0],
            "findings": conn.execute("SELECT COALESCE(SUM(findings),0) FROM artifacts").fetchone()[0],
            "encrypted": conn.execute("SELECT COUNT(*) FROM artifacts WHERE encrypted IS NOT NULL").fetchone()[0],
            "open_alerts": conn.execute("SELECT COUNT(*) FROM alerts WHERE status='Open'").fetchone()[0],
            "resolved_alerts": conn.execute("SELECT COUNT(*) FROM alerts WHERE status='Resolved'").fetchone()[0],
            "events": conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0],
        }
        artifacts = conn.execute("SELECT storage_id,name,classification,records,findings,created FROM artifacts ORDER BY id DESC LIMIT 6").fetchall()
        alerts = conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 4").fetchall()
        activities = conn.execute("SELECT audit.*,users.username FROM audit LEFT JOIN users ON users.id=audit.user_id ORDER BY audit.id DESC LIMIT 7").fetchall()
        classes = conn.execute("SELECT classification,COUNT(*) n FROM artifacts GROUP BY classification").fetchall()
        event_days = conn.execute("SELECT substr(time,1,10) day,COUNT(*) count FROM audit GROUP BY day ORDER BY day DESC LIMIT 7").fetchall()
    labels = [r["classification"] for r in classes]
    return render_template("index.html", stats=stats, artifacts=artifacts, alerts=alerts, activities=activities,
                           chart_labels=labels, chart_values=[r["n"] for r in classes],
                           event_labels=[r["day"] for r in reversed(event_days)], event_values=[r["count"] for r in reversed(event_days)])


@app.route("/scan", methods=["GET", "POST"])
@app.route("/discover", methods=["GET", "POST"])
@require_login
def discover():
    result = None
    if request.method == "POST":
        upload = request.files.get("dataset")
        if upload and upload.filename:
            original_name = secure_filename(upload.filename)
            ext = Path(original_name).suffix.casefold()
            raw = upload.stream.read(MAX_UPLOAD_BYTES + 1)
        else:
            pasted = request.form.get("dataset_text", "")
            if not pasted.strip():
                flash("Choose a CSV/Excel file or paste synthetic CSV content.", "error")
                return redirect(url_for("discover"))
            original_name = secure_filename(request.form.get("dataset_name", "pasted_dataset.csv")) or "pasted_dataset.csv"
            if Path(original_name).suffix.casefold() != ".csv": original_name = Path(original_name).stem + ".csv"
            ext = ".csv"
            raw = pasted.encode("utf-8")
        if ext.lstrip(".") not in current_app.config["ALLOWED_EXTENSIONS"]:
            flash("Only .csv, .txt, and .xlsx files are accepted.", "error")
            return redirect(url_for("discover"))
        if len(raw) > MAX_UPLOAD_BYTES:
            flash("File is too large. Maximum allowed size is 5 MB.", "error")
            return redirect(url_for("discover"))
        try:
            headers, rows = _parse_data(raw, original_name)
            if len(rows) > MAX_ROWS: raise ValueError(f"Maximum {MAX_ROWS} data rows are supported per scan.")
        except (UnicodeDecodeError, csv.Error, ValueError, OSError, zipfile.BadZipFile, InvalidFileException) as exc:
            current_app.logger.info("Dataset parse rejected (%s)", type(exc).__name__)
            flash("The dataset could not be parsed. Check the format and the row/column limits.", "error")
            return redirect(url_for("discover"))
        findings, sensitive_map = scan_rows(headers, rows)
        classification = classification_for(findings)
        masked = serialize_rows(headers, rows, sensitive_map, "masked")
        pseudonymized = serialize_rows(headers, rows, sensitive_map, "pseudonymized")
        minimized = serialize_rows(headers, rows, sensitive_map, "minimized")
        storage_id = secrets.token_urlsafe(24)
        encrypted = keyring().encrypt(raw)
        safe_name = original_name[:120] or "dataset" + ext
        with db() as conn:
            cur = conn.execute("INSERT INTO artifacts(name,classification,records,findings,created,encrypted,storage_id,owner_id,original_ext,findings_json,masked_content,pseudonymized_content,minimized_content) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (safe_name, classification, len(rows), sum(f["count"] for f in findings), now(), encrypted, storage_id, g.user["id"], ext.lstrip("."), json.dumps(findings), keyring().encrypt(masked), keyring().encrypt(pseudonymized), keyring().encrypt(minimized)))
            dataset_id = cur.lastrowid
        audit("Dataset uploaded and scanned", "data_discovery", f"{len(rows)} rows; {len(findings)} field findings; classification {classification}", "success", "High" if classification in ("PHI", "Restricted") else "Info", dataset_id)
        if classification != "Public":
            create_alert("Sensitive dataset discovered", f"Dataset #{dataset_id} was classified as {classification}.", "Critical" if classification in ("PHI", "Restricted") else "High", "data_discovery", dataset_id)
        result = {"name": safe_name, "storage_id": storage_id, "records": len(rows), "findings": findings, "classification": classification}
    return render_template("discover.html", result=result)


@app.route("/vault")
@app.route("/protection")
@require_login
def protection():
    with db() as conn:
        items = conn.execute("SELECT storage_id,name,classification,records,findings,created,length(encrypted) bytes,owner_id FROM artifacts ORDER BY id DESC").fetchall()
    visible = [item for item in items if g.user["role"] == "admin" or item["owner_id"] == g.user["id"] or item["owner_id"] is None]
    key_source = "Environment key ring" if _configured_keys() else "Local development key file"
    return render_template("protection.html", items=visible, key_source=key_source)


@app.route("/vault/<int:item_id>/decrypt", methods=["POST"])
@require_login
def legacy_decrypt(item_id):
    with db() as conn:
        item = conn.execute("SELECT storage_id FROM artifacts WHERE id=?", (item_id,)).fetchone()
    if not item: abort(404)
    return redirect(url_for("decrypt", storage_id=item["storage_id"]), code=307)


@app.route("/dataset/<storage_id>/decrypt", methods=["POST"])
@require_login
def decrypt(storage_id):
    item = get_owned_dataset(storage_id)
    try:
        content = decrypt_artifact(item)
    except (InvalidToken, RuntimeError):
        flash("Decryption failed. Check the configured key ring and recovery key.", "error")
        abort(409)
    audit("Dataset decrypted", "data_protection", f"Authorized decryption of dataset #{item['id']}", "success", "High", item["id"])
    if item["original_ext"] == "xlsx":
        headers, rows = _parse_data(content, item["name"])
        preview = serialize_rows(headers, rows, {}, "original").decode("utf-8")[:20000]
    else:
        preview = content[:20000].decode("utf-8", errors="replace")
    return render_template("decrypt.html", item=item, preview=preview)


@app.route("/dataset/<storage_id>/download/<kind>", methods=["POST"])
@require_login
def download_dataset(storage_id, kind):
    item = get_owned_dataset(storage_id)
    if kind == "original":
        content = decrypt_artifact(item)
        action = "Original dataset exported"
        severity = "High"
    elif kind in ("masked", "pseudonymized", "minimized"):
        blob = item["masked_content"] if kind == "masked" else item["pseudonymized_content"] if kind == "pseudonymized" else item["minimized_content"]
        if blob:
            content = keyring().decrypt(blob)
        else:
            # Legacy rows have no transformed copy; derive a safe redacted CSV from decrypted content.
            plain = decrypt_artifact(item)
            headers, rows = _parse_data(plain, item["name"])
            findings, mapping = scan_rows(headers, rows)
            content = serialize_rows(headers, rows, mapping, kind)
    else:
        abort(404)
    audit(action if kind == "original" else f"{kind.title()} dataset exported", "data_export", f"{kind.title()} copy exported for dataset #{item['id']}", "success", severity if kind == "original" else "Info", item["id"])
    output = io.BytesIO(content)
    if kind == "original" and item["original_ext"] == "xlsx":
        download_name = item["name"]
        mimetype = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else:
        download_name = f"{Path(item['name']).stem}_{kind}.csv"
        mimetype = "text/csv"
    response = send_file(output, mimetype=mimetype, as_attachment=True, download_name=download_name)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/dataset/<storage_id>/retention", methods=["POST"])
@require_admin
def set_retention(storage_id):
    retention = request.form.get("retention_until", "").strip()
    if retention and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", retention): abort(400)
    try:
        if retention: datetime.strptime(retention, "%Y-%m-%d")
    except ValueError: abort(400)
    with db() as conn:
        result = conn.execute("UPDATE artifacts SET retention_until=? WHERE storage_id=?", ((retention + " 23:59:59 UTC") if retention else None, storage_id))
    if not result.rowcount: abort(404)
    audit("Dataset retention updated", "privacy", f"Retention setting updated for dataset {storage_id[:8]}")
    flash("Retention date updated." if retention else "Retention date cleared.", "success")
    return redirect(url_for("protection"))


@app.route("/alerts")
@app.route("/monitoring")
@require_login
def monitoring():
    with db() as conn:
        alerts = conn.execute("SELECT alerts.*,artifacts.name dataset_name FROM alerts LEFT JOIN artifacts ON artifacts.id=alerts.dataset_id ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,alerts.id DESC").fetchall()
        recent = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 30").fetchall()
        counts = conn.execute("SELECT severity,COUNT(*) n FROM alerts GROUP BY severity").fetchall()
    return render_template("monitoring.html", alerts=alerts, recent=recent, severity_labels=[r["severity"] for r in counts], severity_values=[r["n"] for r in counts], alert_form=AlertForm())


@app.route("/alerts/<int:alert_id>/resolve", methods=["POST"])
@require_admin
def resolve_alert(alert_id):
    form = AlertForm()
    if not form.validate_on_submit(): abort(400)
    with db() as conn:
        result = conn.execute("UPDATE alerts SET status='Resolved',resolution_notes=?,resolved_by=? WHERE id=? AND status='Open'", (form.notes.data.strip()[:500], g.user["id"], alert_id))
    if result.rowcount:
        audit("Alert resolved", "incident_response", f"Alert #{alert_id} resolved; analyst notes recorded", user_id=g.user["id"])
        flash("Alert resolved and added to the incident history.", "success")
    else: flash("Alert not found or already resolved.", "error")
    return redirect(url_for("monitoring"))


@app.route("/simulate", methods=["POST"])
@require_admin
def simulate():
    for i in range(5):
        with db() as conn:
            synthetic_ip_ref = hashlib.sha256((current_app.config["SECRET_KEY"] + "192.0.2.44").encode()).hexdigest()[:20]
            conn.execute("INSERT INTO auth_attempts(username,ip,success,created_at) VALUES(?,?,0,?)", ("synthetic-demo", synthetic_ip_ref, now()))
            conn.execute("INSERT INTO audit(time,action,detail,severity,user_id,event_type,result) VALUES(?,?,?,?,?,?,?)", (now(), "Authentication failure simulated", f"Synthetic failed sign-in event {i+1}; reserved documentation address", "High", g.user["id"], "simulation", "denied"))
    create_alert("Brute-force behavior simulated", "Five synthetic authentication failures were generated for demonstration.", "Critical", "simulation")
    flash("Synthetic simulation complete: five events and one Critical alert were recorded.", "success")
    return redirect(url_for("monitoring"))


@app.route("/audit")
@require_login
def audit_page():
    date_from, date_to = request.args.get("from", "")[:10], request.args.get("to", "")[:10]
    activity = request.args.get("activity", "")[:60]
    user_filter = request.args.get("user", "")[:80]
    query = "SELECT audit.*,users.username FROM audit LEFT JOIN users ON users.id=audit.user_id WHERE 1=1"
    params = []
    if date_from: query += " AND substr(audit.time,1,10)>=?"; params.append(date_from)
    if date_to: query += " AND substr(audit.time,1,10)<=?"; params.append(date_to)
    if activity: query += " AND audit.event_type=?"; params.append(activity)
    if user_filter: query += " AND users.username LIKE ?"; params.append(f"%{user_filter}%")
    query += " ORDER BY audit.id DESC LIMIT 500"
    with db() as conn:
        entries = conn.execute(query, params).fetchall()
        users = conn.execute("SELECT username FROM users ORDER BY username").fetchall()
    return render_template("audit.html", entries=entries, users=users, filters={"from": date_from, "to": date_to, "activity": activity, "user": user_filter})


@app.route("/privacy", methods=["GET", "POST"])
@require_login
def privacy():
    if request.method == "POST":
        form = request.form
        request_type = form.get("request_type", "")
        allowed = {"Access", "Rectification", "Erasure", "Portability", "Restriction", "Breach simulation"}
        if request_type not in allowed: abort(400)
        notes = (form.get("notes", "") or "").strip()[:400]
        with db() as conn:
            conn.execute("INSERT INTO privacy_requests(user_id,request_type,notes,created_at) VALUES(?,?,?,?)", (g.user["id"], request_type, notes, now()))
        audit("Privacy request created", "privacy", f"Educational privacy workflow request: {request_type}")
        if request_type == "Breach simulation":
            create_alert("Simulated privacy breach notification", "Synthetic breach workflow opened. This demonstration does not notify a regulator or data subject.", "High", "privacy_simulation")
        flash("Privacy workflow request recorded for this demonstration.", "success")
        return redirect(url_for("privacy"))
    with db() as conn:
        summary = conn.execute("SELECT COUNT(*) datasets,COALESCE(SUM(records),0) records,COALESCE(SUM(findings),0) findings FROM artifacts").fetchone()
        requests = conn.execute("SELECT privacy_requests.*,users.username FROM privacy_requests LEFT JOIN users ON users.id=privacy_requests.user_id ORDER BY id DESC LIMIT 50").fetchall()
        retention = conn.execute("SELECT COUNT(*) count FROM artifacts WHERE retention_until IS NOT NULL AND retention_until<?", (now(),)).fetchone()[0]
    return render_template("privacy.html", summary=summary, requests=requests, expired_retention=retention)


@app.route("/admin")
@require_admin
def admin():
    with db() as conn:
        users = conn.execute("SELECT id,username,email,role,active,created_at,last_login,failed_count,locked_until FROM users ORDER BY id").fetchall()
        stats = {"users": len(users), "datasets": conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], "audits": conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0], "alerts": conn.execute("SELECT COUNT(*) FROM alerts WHERE status='Open'").fetchone()[0]}
        datasets = conn.execute("SELECT name,classification,records,findings,created FROM artifacts ORDER BY id DESC LIMIT 30").fetchall()
        attempts = conn.execute("SELECT username,success,created_at,ip FROM auth_attempts ORDER BY id DESC LIMIT 20").fetchall()
    return render_template("admin.html", users=users, stats=stats, datasets=datasets, attempts=attempts)


@app.route("/admin/users/<int:user_id>/role", methods=["POST"])
@require_admin
def change_role(user_id):
    role = request.form.get("role", "")
    if role not in {"admin", "user"} or user_id == g.user["id"]: abort(400)
    with db() as conn: result = conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
    if not result.rowcount: abort(404)
    audit("User role changed", "user_management", f"User #{user_id} role changed to {role}")
    flash("User role updated.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/users/<int:user_id>/active", methods=["POST"])
@require_admin
def toggle_user(user_id):
    if user_id == g.user["id"]: abort(400)
    with db() as conn:
        row = conn.execute("SELECT active FROM users WHERE id=?", (user_id,)).fetchone()
        if not row: abort(404)
        conn.execute("UPDATE users SET active=? WHERE id=?", (0 if row["active"] else 1, user_id))
    audit("User account status changed", "user_management", f"User #{user_id} account active state toggled")
    return redirect(url_for("admin"))


def _csv_response(filename, headers, rows, report_type):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([csv_safe(h) for h in headers])
    for row in rows: writer.writerow([csv_safe(v) for v in row])
    audit("Report exported", "report_export", f"{report_type} CSV exported")
    response = Response(output.getvalue(), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename={filename}", "Cache-Control": "no-store"})
    return response


@app.route("/reports")
@require_login
def reports():
    return render_template("reports.html")


@app.route("/report.csv")
@app.route("/reports/inventory.csv")
@require_login
def inventory_report():
    with db() as conn:
        rows = conn.execute("SELECT storage_id,classification,records,findings,created FROM artifacts ORDER BY id DESC").fetchall()
    safe_rows = [("dataset-" + (r["storage_id"] or "legacy")[:8], r["classification"], r["records"], r["findings"], r["created"]) for r in rows]
    return _csv_response("cybershield-inventory.csv", ["Dataset reference", "Classification", "Rows", "Findings", "Created UTC"], safe_rows, "dataset inventory")


@app.route("/reports/audit.csv")
@require_admin
def audit_report():
    with db() as conn:
        rows = conn.execute("SELECT audit.time,COALESCE(users.username,'system'),audit.action,audit.event_type,audit.detail,audit.result,audit.severity FROM audit LEFT JOIN users ON users.id=audit.user_id ORDER BY audit.id DESC").fetchall()
    return _csv_response("cybershield-audit.csv", ["Time UTC", "User", "Action", "Event type", "Detail", "Result", "Severity"], [tuple(r) for r in rows], "security audit")


@app.route("/reports/incidents.csv")
@require_admin
def incident_report():
    with db() as conn:
        rows = conn.execute("SELECT time,title,event_type,severity,status,resolution_notes FROM alerts ORDER BY id DESC").fetchall()
    return _csv_response("cybershield-incidents.csv", ["Time UTC", "Incident", "Event type", "Severity", "Status", "Resolution notes"], [tuple(r) for r in rows], "incident")


@app.route("/reports/privacy.txt")
@require_login
def privacy_report():
    with db() as conn:
        summary = conn.execute("SELECT COUNT(*) datasets,COALESCE(SUM(records),0) records,COALESCE(SUM(findings),0) findings FROM artifacts").fetchone()
        requests = conn.execute("SELECT request_type,status,created_at FROM privacy_requests ORDER BY id DESC").fetchall()
        labels = conn.execute("SELECT classification,COUNT(*) n FROM artifacts GROUP BY classification").fetchall()
    body = ["CYBERSHIELD PRO — EDUCATIONAL PRIVACY ASSESSMENT", "Not a legal assessment or GDPR compliance certificate.", "", f"Datasets: {summary['datasets']}", f"Rows across datasets: {summary['records']}", f"Pattern findings: {summary['findings']}", "", "Classification summary:"]
    body.extend(f"- {r['classification']}: {r['n']} dataset(s)" for r in labels)
    body.extend(["", "Privacy workflow requests:"])
    body.extend(f"- {r['created_at']} | {r['request_type']} | {r['status']}" for r in requests)
    body.extend(["", "Limitations: pattern matching can miss data or produce false positives; this report does not establish lawful basis, fulfill statutory rights, or certify regulatory compliance."])
    audit("Privacy report exported", "report_export", "Aggregate educational privacy summary exported")
    return Response("\n".join(body), mimetype="text/plain; charset=utf-8", headers={"Content-Disposition": "attachment; filename=cybershield-privacy-assessment.txt", "Cache-Control": "no-store"})


@app.errorhandler(429)
def rate_limited(_error):
    create_alert("Authentication rate limit reached", "A request exceeded the configured authentication rate limit.", "Medium", "authentication")
    audit("Rate limit exceeded", "authentication", "Authentication endpoint request rate exceeded", "denied", "Medium")
    return render_template("error.html", code=429, message="Too many requests. Please wait before trying again."), 429


if __name__ == "__main__":
    with app.app_context(): init_db()
    app.run(debug=False, port=int(os.environ.get("PORT", "5000")))
