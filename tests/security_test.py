"""ThreaSense security / penetration test harness.

Runs the real Flask application against a THROWAWAY, freshly-seeded database
and exercises the security controls that matter for a LAN-deployed barangay
record system:

  * authentication, default credentials, brute-force resistance, password policy
  * session handling and invalidation
  * authorization / role separation / object-reference tampering
  * CSRF protection and open-redirect behaviour
  * SQL injection, stored XSS, CSV formula injection, template injection
  * PDF/report injection, file-upload and path-traversal handling
  * security headers, cookie flags, cache and information disclosure
  * encryption at rest and password hashing

The live instance/threaSense.db is never touched. A fresh database is created
in a temp folder, so results also show what a first-run deployment looks like.

Usage:
    python security_test.py
    python security_test.py --verbose

Exit code: 0 when the harness completes (findings are expected before fixes),
1 only for a harness/startup failure. Each check is labelled PASS, VULN, or INFO.
"""

from __future__ import annotations

import csv
import html
import io
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import traceback
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
VERBOSE = "--verbose" in sys.argv

# ── Isolated environment BEFORE importing app.py ────────────────────────────
TMP_DIR = Path(tempfile.mkdtemp(prefix="threasense_security_"))
DB_PATH = TMP_DIR / "threaSense.db"
os.environ["THREASENSE_DB_PATH"] = str(DB_PATH)
os.environ["THREASENSE_INSTANCE_DIR"] = str(TMP_DIR)
os.environ["THREASENSE_SECRETS_FILE"] = str(TMP_DIR / "secrets.env")
os.environ.pop("THREASENSE_HTTPS", None)
os.environ.pop("FLASK_DEBUG", None)

# Test-only first-run credentials. These are supplied to the seeder so the
# harness can sign in; they are NOT shipped defaults (a real first run without
# these variables generates random passwords and prints them once).
CAPTAIN_PW = "Pt-Admin-2026!strong"
SECRETARY_PW = "Pt-Sec-2026!strong"
os.environ["THREASENSE_ADMIN_PASSWORD"] = CAPTAIN_PW
os.environ["THREASENSE_SECRETARY_PASSWORD"] = SECRETARY_PW
# Demo records are opt-in for production. This harness needs them so the
# authorization/IDOR checks have residents and incidents to reference.
os.environ["THREASENSE_SEED_DEMO"] = "1"

sys.path.insert(0, str(BASE_DIR))

RESULTS: list[dict] = []
_current_area = "general"


def area(name: str) -> None:
    global _current_area
    _current_area = name
    print(f"\n--- {name} " + "-" * max(0, 58 - len(name)))


def record(status: str, name: str, detail: str = "") -> None:
    RESULTS.append({"status": status, "area": _current_area, "name": name, "detail": detail})
    if VERBOSE or status != "PASS":
        print(f"  [{status}] {name}" + (f"  — {detail}" if detail else ""))


def check(name: str, secured: bool, detail: str = "") -> bool:
    """secured=True means the control worked; False means a finding."""
    record("PASS" if secured else "VULN", name, detail)
    return bool(secured)


def info(name: str, detail: str = "") -> None:
    record("INFO", name, detail)


def text(resp) -> str:
    return resp.get_data(as_text=True)


def has_traceback(resp) -> bool:
    body = text(resp).lower()
    return "traceback (most recent call last)" in body or "werkzeug.debug" in body


def csrf_from(client, path: str = "/") -> str | None:
    body = text(client.get(path))
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', body)
    return m.group(1) if m else None


def session_csrf(client) -> str | None:
    with client.session_transaction() as sess:
        return sess.get("_csrf_token")


def login(client, username: str, password: str, *, json_mode: bool = False):
    token = csrf_from(client, "/")
    data = {"csrf_token": token or "", "username": username, "password": password}
    headers = {"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"} if json_mode else {}
    return client.post("/", data=data, headers=headers, follow_redirects=False)


def app_ctx():
    return app.app_context()


print("=" * 72)
print(" ThreaSense security / penetration test")
print(f" fresh DB : {DB_PATH}")
print(f" python   : {sys.version.split()[0]}")
print("=" * 72)

area("startup / isolated environment")
try:
    import app as tsapp

    app = tsapp.app
    db = tsapp.db
    User = tsapp.User
    Incident = tsapp.Incident
    Resident = tsapp.Resident
    AuditLog = tsapp.AuditLog
    tsapp.init_db()
    tsapp.startup_self_check()
    record("PASS", "app.py imported and fresh database seeded")
except Exception:
    record("VULN", "app.py imported and fresh database seeded", traceback.format_exc(limit=3))
    print("\nFATAL: cannot continue without importing app.py")
    raise SystemExit(1)

client = app.test_client()
captain = app.test_client()
secretary = app.test_client()

# ── 1. Information disclosure / headers ─────────────────────────────────────
area("information disclosure and security headers")
anon = client.get("/", follow_redirects=False)
headers = anon.headers
for header, label in [
    ("X-Content-Type-Options", "X-Content-Type-Options: nosniff"),
    ("X-Frame-Options", "X-Frame-Options (clickjacking)"),
    ("Referrer-Policy", "Referrer-Policy"),
    ("Permissions-Policy", "Permissions-Policy"),
]:
    check(f"security header {label}", bool(headers.get(header)), headers.get(header, "missing"))

csp = headers.get("Content-Security-Policy")
check("Content-Security-Policy is present", bool(csp), csp or "missing")
hsts = headers.get("Strict-Transport-Security")
info("Strict-Transport-Security", hsts or "not set (app is served over plain HTTP by default)")

for path in [
    "/instance/threaSense.db",
    "/secrets.env",
    "/app.py",
    "/backup.py",
    "/decrypt_export.py",
    "/collect_bundle.py",
    "/bundles/",
    "/backups/",
    "/.git/config",
    "/console",
    "/static/../app.py",
    "/static/..%2fapp.py",
]:
    r = client.get(path, follow_redirects=False)
    check(f"sensitive path not served: {path}", r.status_code == 404, f"HTTP {r.status_code}")

r = client.open("/dashboard", method="TRACE")
check("TRACE method rejected", r.status_code in (405, 501), f"HTTP {r.status_code}")

# Host header handling: no absolute URLs should be built from it.
r = client.get("/", headers={"Host": "evil.example"}, follow_redirects=False)
body = text(r)
check("Host header not reflected into links", "evil.example" not in body, f"HTTP {r.status_code}")

# ── 2. Authentication ───────────────────────────────────────────────────────
area("authentication")
r = login(captain, "admin", "admin123")
check("default captain credentials (admin/admin123) are not accepted", r.status_code != 302,
      "admin/admin123 logged in" if r.status_code == 302 else f"HTTP {r.status_code}")

r = login(secretary, "secretary", "sec123")
check("default secretary credentials (secretary/sec123) are not accepted", r.status_code != 302,
      "secretary/sec123 logged in" if r.status_code == 302 else f"HTTP {r.status_code}")

# Sign in with the test-only seeded passwords for the remaining checks.
captain_r = login(captain, "admin", CAPTAIN_PW)
secretary_r = login(secretary, "secretary", SECRETARY_PW)
check("seeded first-run captain account authenticates", captain_r.status_code == 302,
      f"HTTP {captain_r.status_code}")
check("seeded first-run secretary account authenticates", secretary_r.status_code == 302,
      f"HTTP {secretary_r.status_code}")
if (captain.get("/dashboard", follow_redirects=False).status_code != 200
        or secretary.get("/dashboard", follow_redirects=False).status_code != 200):
    raise SystemExit("Harness sign-in failed; adjust the harness credentials.")

# Generic error messages (no username enumeration by response body).
c1 = app.test_client()
c2 = app.test_client()
r1 = login(c1, "definitely-no-such-user", "wrong-password-123")
r2 = login(c2, "admin", "wrong-password-123")
same_message = text(r1) == text(r2) or (r1.status_code == r2.status_code and "Invalid username or password" in text(r1))
check("login errors do not reveal whether a username exists", same_message,
      f"existing={r2.status_code}, missing={r1.status_code}")

# Brute-force resistance: repeated failures should eventually throttle/lock.
brute = app.test_client()
statuses = []
for i in range(20):
    rr = login(brute, "admin", f"wrong-{i}-password")
    statuses.append(rr.status_code)
throttled = any(s in (429, 423) for s in statuses)
check("login rate limiting / lockout after repeated failures", throttled,
      f"20 failed attempts; status codes={statuses[-5:]}")
tsapp.reset_login_limiter()  # let the rest of the harness sign in normally

# Password policy: 6 characters must not be accepted for a new account.
token = session_csrf(captain)
r = captain.post("/users/add", data={
    "csrf_token": token or "",
    "username": "weak_user",
    "password": "abc123",
    "role": "secretary",
    "full_name": "Weak Password Test",
    "confirm_password": CAPTAIN_PW,
}, follow_redirects=False)
weak_accepted = r.status_code == 302
check("6-character password rejected by policy", not weak_accepted,
      "accepted a 6-character password" if weak_accepted else f"HTTP {r.status_code}")

r = captain.post("/users/add", data={
    "csrf_token": token or "",
    "username": "short_user",
    "password": "abc12",
    "role": "secretary",
    "full_name": "Short Password Test",
    "confirm_password": CAPTAIN_PW,
}, follow_redirects=False)
check("5-character password rejected by policy", r.status_code != 302, f"HTTP {r.status_code}")

# Login CSRF: a POST without a token must not authenticate.
nocsrf = app.test_client()
r = nocsrf.post("/", data={"username": "admin", "password": CAPTAIN_PW}, follow_redirects=False)
nocsrf_authed = nocsrf.get("/dashboard", follow_redirects=False).status_code == 200
check("login POST without CSRF token is rejected", not nocsrf_authed,
      f"HTTP {r.status_code}, authenticated={nocsrf_authed}")

# Logout is a state-changing GET without CSRF protection.
logout_client = app.test_client()
login(logout_client, "admin", CAPTAIN_PW)
r = logout_client.get("/logout", follow_redirects=False)
logged_out = r.status_code == 302 and logout_client.get("/dashboard", follow_redirects=False).status_code == 302
check("logout requires POST + CSRF token", not logged_out,
      "GET /logout clears the session without a CSRF token" if logged_out else f"HTTP {r.status_code}")

# ── 3. Authorization / RBAC ─────────────────────────────────────────────────
area("authorization and access control")
protected = [
    "/about", "/dashboard", "/incidents", "/incidents/add", "/residents",
    "/residents/add", "/analytics", "/reports/monthly", "/report/pdf",
    "/residents/export", "/incidents/export", "/incidents/import",
    "/audit", "/users", "/users/add",
]
anon_client = app.test_client()
failures = []
for path in protected:
    r = anon_client.get(path, follow_redirects=False)
    if r.status_code not in (301, 302):
        failures.append(f"{path}={r.status_code}")
check("anonymous access redirected to login for all protected routes",
      not failures, ", ".join(failures))

for path in ["/users", "/users/add", "/audit"]:
    r = secretary.get(path, follow_redirects=False)
    check(f"secretary denied {path}", r.status_code in (301, 302), f"HTTP {r.status_code}")

# Secretary cannot escalate via a forged POST.
token_sec = session_csrf(secretary)
r = secretary.post("/users/add", data={
    "csrf_token": token_sec or "",
    "username": "escalated",
    "password": "StrongPassword123!",
    "role": "captain",
    "full_name": "Escalation Attempt",
    "confirm_password": SECRETARY_PW,
}, follow_redirects=False)
with app_ctx():
    escalated = User.query.filter_by(username="escalated").first()
check("secretary cannot create a user through the captain endpoint",
      escalated is None and r.status_code in (301, 302),
      f"HTTP {r.status_code}, created={bool(escalated)}")

# Object-reference tampering: raw IDs and junk tokens must 404.
with app_ctx():
    some_incident = Incident.query.first()
    some_resident = Resident.query.first()
    some_user = User.query.first()
    inc_token = tsapp.enc_id(some_incident.id) if some_incident else "x"
    res_token = tsapp.enc_id(some_resident.id) if some_resident else "x"
    udata = (some_user.id, some_user.username) if some_user else (1, "admin")

for path in [
    f"/incidents/view/{inc_token}",
    f"/residents/view/{res_token}",
    f"/users/edit/{tsapp.enc_id(udata[0])}",
]:
    r = secretary.get(path, follow_redirects=False)
    # Secretary may view incidents/residents; only /users/edit is captain-only.
    expected = 200 if "/users/" in path else 200
    check(f"authorized object access works: {path.split('?')[0][:48]}",
          r.status_code in (200, 302), f"HTTP {r.status_code}")

for path in ["/incidents/view/1", "/residents/view/1", "/incidents/view/not-a-token",
             "/residents/view/%00", "/users/edit/1"]:
    r = secretary.get(path, follow_redirects=False)
    check(f"tampered/raw object token rejected: {path[:48]}",
          r.status_code in (404, 302), f"HTTP {r.status_code}")

r = secretary.get(f"/users/deactivate/{tsapp.enc_id(udata[0])}", follow_redirects=False)
check("GET on user-deactivation endpoint rejected", r.status_code == 405, f"HTTP {r.status_code}")
r = secretary.get(f"/residents/deactivate/{res_token}", follow_redirects=False)
check("GET on resident-deactivation endpoint rejected", r.status_code == 405, f"HTTP {r.status_code}")

# ── 4. CSRF ─────────────────────────────────────────────────────────────────
area("CSRF protection")
with app_ctx():
    before = Incident.query.count()
token_sec = session_csrf(secretary)

r = secretary.post("/incidents/add", data={
    "incident_type": "Theft", "severity": "Low", "zone": "Purok 1",
    "complainant": "CSRF Missing Token",
}, follow_redirects=False)
with app_ctx():
    after_missing = Incident.query.count()
check("incident POST without CSRF token is rejected",
      after_missing == before, f"count {before} -> {after_missing}")

r = secretary.post("/incidents/add", data={
    "csrf_token": "forged-token-value",
    "incident_type": "Theft", "severity": "Low", "zone": "Purok 1",
    "complainant": "CSRF Forged Token",
}, follow_redirects=False)
with app_ctx():
    after_forged = Incident.query.count()
check("incident POST with forged CSRF token is rejected",
      after_forged == before, f"count {before} -> {after_forged}")

r = secretary.post("/incidents/add", data={
    "incident_type": "Theft", "severity": "Low", "zone": "Purok 1",
    "complainant": "CSRF AJAX",
}, headers={"X-Requested-With": "XMLHttpRequest"}, follow_redirects=False)
check("AJAX POST without CSRF returns HTTP 400 JSON",
      r.status_code == 400 and r.is_json, f"HTTP {r.status_code}, json={r.is_json}")

# Token from one session must not work in another.
other = app.test_client()
login(other, "secretary", SECRETARY_PW)
token_other = session_csrf(other)
r = secretary.post("/incidents/add", data={
    "csrf_token": token_other or "",
    "incident_type": "Theft", "severity": "Low", "zone": "Purok 1",
    "complainant": "CSRF Cross Session",
}, follow_redirects=False)
with app_ctx():
    after_cross = Incident.query.count()
check("CSRF token from another session is rejected",
      after_cross == before, f"count {before} -> {after_cross}")

# Valid token still works.
r = secretary.post("/incidents/add", data={
    "csrf_token": token_sec or "",
    "incident_type": "Theft", "severity": "Low", "zone": "Purok 1",
    "complainant": "CSRF Valid",
}, follow_redirects=False)
with app_ctx():
    after_valid = Incident.query.count()
check("valid CSRF token is accepted", after_valid == before + 1,
      f"count {before} -> {after_valid}")

# Open redirect on CSRF failure via attacker-controlled Referer.
r = secretary.post("/incidents/add", data={"incident_type": "Theft"}, headers={
    "Referer": "https://evil.example/phish",
}, follow_redirects=False)
location = r.headers.get("Location", "")
check("CSRF failure does not redirect to an external Referer",
      "evil.example" not in location, f"Location={location}")

# ── 5. Injection ────────────────────────────────────────────────────────────
area("injection: SQL, XSS, CSV, template")

# SQL injection attempts.
sqli_payloads = ["' OR 1=1--", "' OR '1'='1", "'; DROP TABLE incident;--", "1' UNION SELECT 1,2,3--"]
for payload in sqli_payloads:
    r = secretary.get("/incidents", query_string={"q": payload, "status": payload})
    body = text(r)
    bad = has_traceback(r) or "sqlite3." in body or "OperationalError" in body or "syntax error" in body.lower()
    check(f"SQLi payload safely handled in incident search: {payload[:24]}",
          r.status_code == 200 and not bad, f"HTTP {r.status_code}")

r = secretary.get("/residents", query_string={"q": "' OR '1'='1", "purok": "' OR 1=1--"})
check("SQLi payload safely handled in resident search",
      r.status_code == 200 and not has_traceback(r), f"HTTP {r.status_code}")

r = login(app.test_client(), "' OR 1=1--", "anything")
check("SQLi login bypass rejected", r.status_code != 302, f"HTTP {r.status_code}")

# Stored XSS payloads.
xss = "<script>alert(1)</script>"
xss_attr = '"><img src=x onerror=alert(1)>'
with app_ctx():
    before_res = Resident.query.count()

r = secretary.post("/residents/add", data={
    "csrf_token": session_csrf(secretary) or "",
    "full_name": xss,
    "birthday": "1990-01-01",
    "gender": "Female",
    "civil_status": "Single",
    "contact": "09123456789",
    "address": xss_attr,
    "purok": "Purok 1",
    "is_household_head": "yes",
}, follow_redirects=False)
with app_ctx():
    xss_resident = Resident.query.order_by(Resident.id.desc()).first()
    xss_resident_id = xss_resident.id if xss_resident else None
    after_res = Resident.query.count()
check("stored-XSS resident record created for testing",
      xss_resident_id is not None and after_res == before_res + 1, f"HTTP {r.status_code}")

if xss_resident_id:
    r = secretary.get(f"/residents/view/{tsapp.enc_id(xss_resident_id)}")
    body = text(r)
    check("stored XSS escaped on resident profile",
          xss not in body and html.escape(xss) in body,
          "raw payload rendered" if xss in body else "escaped")
    r = secretary.get("/residents", query_string={"q": "script"})
    body = text(r)
    check("stored XSS escaped in resident list",
          xss not in body and html.escape(xss) in body,
          "raw payload rendered" if xss in body else "escaped")

r = secretary.post("/incidents/add", data={
    "csrf_token": session_csrf(secretary) or "",
    "incident_type": "Other",
    "incident_type_other": xss,
    "severity": "Low",
    "zone": "Purok 1",
    "complainant": xss,
    "complainant_age": "30",
    "complainant_contact": "09123456789",
    "respondent": xss_attr,
    "description": xss,
}, follow_redirects=False)
with app_ctx():
    xss_incident = Incident.query.order_by(Incident.id.desc()).first()
    xss_incident_id = xss_incident.id if xss_incident else None
check("stored-XSS incident record created for testing",
      xss_incident_id is not None, f"HTTP {r.status_code}")

if xss_incident_id:
    r = secretary.get(f"/incidents/view/{tsapp.enc_id(xss_incident_id)}")
    body = text(r)
    check("stored XSS escaped on incident detail",
          xss not in body and html.escape(xss) in body,
          "raw payload rendered" if xss in body else "escaped")
    r = secretary.get("/incidents", query_string={"q": "script"})
    body = text(r)
    check("stored XSS escaped in incident list",
          xss not in body and html.escape(xss) in body,
          "raw payload rendered" if xss in body else "escaped")
    r = secretary.get("/api/search", query_string={"q": "script"})
    check("search API returns JSON (client escapes values)",
          r.is_json, f"Content-Type={r.headers.get('Content-Type')}")

# Template injection must stay literal.
r = secretary.get("/incidents", query_string={"q": "{{7*7}}"})
check("template-expression payload is not evaluated",
      "49" not in text(r) or "{{7*7}}" in text(r), f"HTTP {r.status_code}")

# CSV formula injection in exports.
formula = "=cmd|' /C calc'!A0"
with app_ctx():
    formula_res = Resident(
        full_name=formula, birthday=None, gender="Female", civil_status="Single",
        contact="09123456789", address="Formula Test", purok="Purok 1",
        is_household_head=False, status="Active", created_by=1,
    )
    db.session.add(formula_res)
    formula_inc = Incident(
        incident_type="Theft", complainant="=1+1", severity="Low", status="Open",
        zone="Purok 1", created_by=1,
    )
    db.session.add(formula_inc)
    db.session.commit()

r = captain.get("/residents/export")
rows = list(csv.reader(io.StringIO(text(r))))
formula_cells = [row for row in rows[1:] if row and row[1] == formula]
starts_formula = bool(formula_cells) and formula_cells[0][1].startswith(("=", "+", "-", "@"))
check("CSV export neutralises formula injection (residents)", not starts_formula,
      "cell starts with '='; spreadsheet will execute it" if starts_formula else "escaped")

r = captain.get("/incidents/export")
rows = list(csv.reader(io.StringIO(text(r))))
inc_formula = [row for row in rows[1:] if len(row) > 2 and row[2] == "=1+1"]
starts_formula_i = bool(inc_formula) and inc_formula[0][2].startswith(("=", "+", "-", "@"))
check("CSV export neutralises formula injection (incidents)", not starts_formula_i,
      "cell starts with '='; spreadsheet will execute it" if starts_formula_i else "escaped")

# Decrypted plaintext utility writes CSV too; same risk applies.

# ── 6. File upload / path handling ──────────────────────────────────────────
area("file upload and path handling")
r = secretary.post("/incidents/import", data={
    "csrf_token": session_csrf(secretary) or "",
    "csv_file": (io.BytesIO(b"not a csv"), "payload.html"),
}, content_type="multipart/form-data", follow_redirects=False)
check("non-.csv upload rejected by extension", r.status_code in (301, 302),
      f"HTTP {r.status_code}")

r = secretary.post("/incidents/import", data={
    "csrf_token": session_csrf(secretary) or "",
    "csv_file": (io.BytesIO(b"Blotter No,Incident Type\n"), "../../evil.csv"),
}, content_type="multipart/form-data", follow_redirects=False)
check("upload filename is not used as a filesystem path",
      not (BASE_DIR.parent / "evil.csv").exists() and not (TMP_DIR / "evil.csv").exists(),
      f"HTTP {r.status_code}")

# ── 7. Business logic ───────────────────────────────────────────────────────
area("business logic and validation")
# Invalid enum values must not be stored.
token_sec = session_csrf(secretary)
r = secretary.post("/incidents/add", data={
    "csrf_token": token_sec or "",
    "incident_type": "Theft", "severity": "Ultra", "zone": "Purok 999",
    "complainant": "Invalid Enum", "complainant_age": "-5",
    "complainant_contact": "abc",
}, follow_redirects=False)
with app_ctx():
    bad_inc = Incident.query.filter_by(complainant="Invalid Enum").first()
check("invalid severity/zone/age/contact rejected", bad_inc is None, f"HTTP {r.status_code}")

r = secretary.post("/residents/add", data={
    "csrf_token": token_sec or "",
    "full_name": "", "birthday": "2999-01-01", "contact": "call-me",
    "purok": "Purok 1", "is_household_head": "no",
}, follow_redirects=False)
check("blank name / future birthday / alphabetic contact rejected",
      r.status_code == 400, f"HTTP {r.status_code}")

# Captain cannot deactivate their own account.
token_cap = session_csrf(captain)
with app_ctx():
    captain_id = User.query.filter_by(username="admin").first().id
r = captain.post(f"/users/deactivate/{tsapp.enc_id(captain_id)}", data={
    "csrf_token": token_cap or "", "confirm_password": CAPTAIN_PW,
}, follow_redirects=False)
with app_ctx():
    still_active = User.query.filter_by(username="admin").first().is_active
check("captain cannot deactivate their own account", still_active, f"HTTP {r.status_code}")

# Self-demotion can leave the barangay with no captain.
r = captain.post("/users/add", data={
    "csrf_token": token_cap or "",
    "username": "captain2", "password": "StrongPassword123!",
    "role": "captain", "full_name": "Second Captain",
    "confirm_password": CAPTAIN_PW,
}, follow_redirects=False)
with app_ctx():
    captain2 = User.query.filter_by(username="captain2").first()
    captain2_id = captain2.id if captain2 else None
check("second captain account created for continuity test", captain2_id is not None, f"HTTP {r.status_code}")

if captain2_id:
    c2 = app.test_client()
    login(c2, "captain2", "StrongPassword123!")
    # Make captain2 the only active Captain, then try to demote it.
    with app_ctx():
        admin_user = User.query.filter_by(username="admin").first()
        admin_was_active = admin_user.is_active
        admin_user.is_active = False
        db.session.commit()
    r = c2.post(f"/users/edit/{tsapp.enc_id(captain2_id)}", data={
        "csrf_token": session_csrf(c2) or "",
        "username": "captain2", "full_name": "Second Captain",
        "role": "secretary", "new_password": "",
        "confirm_password": "StrongPassword123!",
    }, follow_redirects=False)
    with app_ctx():
        demoted = db.session.get(User, captain2_id).role == "secretary"
        admin_user = User.query.filter_by(username="admin").first()
        admin_user.is_active = admin_was_active
        db.session.commit()
    check("captain cannot demote the last active captain (continuity)",
          not demoted, "self-demotion accepted; the barangay can be left with no captain"
          if demoted else f"HTTP {r.status_code}")

# ── 8. Session invalidation on password change ──────────────────────────────
area("session lifecycle")
# Client A is the existing secretary session. Captain changes the secretary's password.
with app_ctx():
    sec_user = User.query.filter_by(username="secretary").first()
    sec_id = sec_user.id
r = captain.post(f"/users/edit/{tsapp.enc_id(sec_id)}", data={
    "csrf_token": session_csrf(captain) or "",
    "username": "secretary", "full_name": "Barangay Secretary",
    "role": "secretary", "new_password": "NewSecretaryPass123!",
    "confirm_password": CAPTAIN_PW,
}, follow_redirects=False)
r_old = secretary.get("/dashboard", follow_redirects=False)
check("existing sessions are invalidated when a password changes",
      r_old.status_code in (301, 302),
      "old session still has access after the password was changed"
      if r_old.status_code == 200 else f"HTTP {r_old.status_code}")

# ── 9. Encryption and hashing ───────────────────────────────────────────────
area("encryption at rest and password storage")
con = sqlite3.connect(str(DB_PATH))
try:
    inc_row = con.execute(
        "SELECT complainant, description FROM incident WHERE complainant IS NOT NULL LIMIT 1"
    ).fetchone()
    res_row = con.execute(
        "SELECT full_name, contact FROM resident WHERE full_name IS NOT NULL LIMIT 1"
    ).fetchone()
    user_row = con.execute("SELECT username, password FROM user LIMIT 1").fetchone()
finally:
    con.close()

check("incident PII is ciphertext at rest",
      bool(inc_row) and all(v is None or str(v).startswith("gAAAA") for v in inc_row),
      f"sample={str(inc_row[0])[:12] if inc_row else 'none'}...")
check("resident PII is ciphertext at rest",
      bool(res_row) and all(v is None or str(v).startswith("gAAAA") for v in res_row),
      f"sample={str(res_row[0])[:12] if res_row else 'none'}...")
check("passwords are stored as slow hashes, never plaintext",
      bool(user_row) and user_row[1].startswith(("scrypt:", "pbkdf2:")),
      f"hash prefix={user_row[1].split(':')[0] if user_row else 'none'}")

secrets_file = TMP_DIR / "secrets.env"
check("secrets are generated outside the source tree",
      secrets_file.exists() and (BASE_DIR / "secrets.env").exists() is False,
      str(secrets_file))
key_source = (BASE_DIR / "app.py").read_text(encoding="utf-8", errors="ignore")
check("no hard-coded Fernet/SECRET_KEY literal in app.py",
      "Fernet(b'" not in key_source and "SECRET_KEY = '" not in key_source,
      "static key literal found" if "Fernet(b'" in key_source else "resolved from secrets store")

# ── 10. Report/PDF injection ────────────────────────────────────────────────
area("report and PDF injection")
r = captain.get("/report/pdf")
check("PDF report still generates with hostile stored text",
      r.status_code == 200 and r.data[:4] == b"%PDF",
      f"HTTP {r.status_code}, {len(r.data)} bytes")
r = captain.get("/analytics")
check("analytics still renders with hostile stored text",
      r.status_code == 200 and not has_traceback(r), f"HTTP {r.status_code}")

# The offline model must only ever see non-identifying incident fields.
import forecasting
app_source = (BASE_DIR / "app.py").read_text(encoding="utf-8", errors="ignore")
ml_snippet = app_source.split("def ml_threat_forecast", 1)[-1].split("\ndef ", 1)[0]
pii_fields = ("Incident.complainant", "Incident.respondent", "Incident.description",
              "Incident.complainant_contact", "Incident.complainant_address",
              "Incident.respondent_address", "Incident.location", "Incident.responder")
check("ML forecast queries only purok, severity, and date columns",
      all(term in ml_snippet for term in
          ("Incident.zone", "Incident.severity",
           "Incident.incident_date", "Incident.created_at"))
      and not any(term in ml_snippet for term in pii_fields),
      "no PII columns selected")
check("ML forecast does not load full encrypted incident rows",
      "Incident.query.all()" not in ml_snippet,
      "column projection keeps PII encrypted and unread")
forecast_source = (BASE_DIR / "forecasting.py").read_text(encoding="utf-8", errors="ignore").lower()
check("forecasting module contains no PII field names",
      not any(term in forecast_source for term in
              ("complainant", "respondent", "description", "contact", "address", "full_name")),
      "module is zone/severity/date only")

# If scikit-learn is absent, the dashboard and PDF must degrade gracefully.
_original_ml = forecasting.ML_AVAILABLE
try:
    forecasting.ML_AVAILABLE = False
    r = captain.get("/report/pdf")
    check("PDF report renders when ML libraries are unavailable",
          r.status_code == 200 and r.data[:4] == b"%PDF", f"HTTP {r.status_code}")
    r = captain.get("/dashboard")
    check("dashboard shows the ML fallback notice",
          r.status_code == 200
          and "Machine-learning forecast unavailable" in r.get_data(as_text=True),
          f"HTTP {r.status_code}")
finally:
    forecasting.ML_AVAILABLE = _original_ml
r = captain.get("/reports/monthly", query_string={"year": "abc", "month": "999"})
check("monthly report handles malformed parameters",
      r.status_code == 200 and not has_traceback(r), f"HTTP {r.status_code}")

# ── 11. Caching of sensitive pages ──────────────────────────────────────────
area("sensitive response caching")
r = captain.get("/dashboard")
cache = r.headers.get("Cache-Control", "")
check("authenticated pages are marked no-store", "no-store" in cache.lower(),
      cache or "Cache-Control missing")

# ── 12. Summary ─────────────────────────────────────────────────────────────
counts = {}
for item in RESULTS:
    counts[item["status"]] = counts.get(item["status"], 0) + 1

print("\n" + "=" * 72)
print(" SECURITY TEST SUMMARY")
print("=" * 72)
for key in ("PASS", "VULN", "INFO"):
    print(f"  {key:<4}: {counts.get(key, 0)}")
print(f"  total: {len(RESULTS)}")

findings = [r for r in RESULTS if r["status"] == "VULN"]
if findings:
    print("\n  FINDINGS")
    for i, f in enumerate(findings, 1):
        print(f"  {i:02d}. [{f['area']}] {f['name']}")
        if f["detail"]:
            print(f"      {f['detail']}")

out = TMP_DIR / "security_results.json"
out.write_text(json.dumps(RESULTS, indent=2), encoding="utf-8")
print(f"\n  Results JSON: {out}")
print(f"  Temp database: {DB_PATH}")
print("  Delete the temp folder when you no longer need it.")
print("=" * 72)
