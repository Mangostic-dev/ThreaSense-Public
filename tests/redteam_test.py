"""Offline red-team verification for ThreaSense.

Codifies the adversarial categories from the Claude-Red methodology against a
THROWAWAY database, with no cloud model and no network access:

  * authentication bypass, session fixation, brute-force throttling
  * role separation and object-reference (IDOR) token tampering
  * CSRF, SQL injection, stored XSS, template injection, CSV formula injection
  * upload/path-traversal handling and request-size limits
  * security headers, cache policy and information disclosure
  * encryption at rest, password hashing and session invalidation
  * backup/restore integrity and source/dependency hygiene
  * production-safe demo-data gate (fresh install must start empty)

The live instance/threaSense.db is never opened. Every check runs against a
fresh temp database. This is an internal adversarial regression suite, not a
third-party penetration test and not a guarantee that the system is invulnerable.

Usage:
    python redteam_test.py
    python redteam_test.py --verbose

Exit code: 0 when no VULN is found, 1 otherwise.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
VERBOSE = "--verbose" in sys.argv

# ── Isolated environment BEFORE importing app.py ────────────────────────────
TMP_DIR = Path(tempfile.mkdtemp(prefix="threasense_redteam_"))
DB_PATH = TMP_DIR / "threaSense.db"
os.environ["THREASENSE_DB_PATH"] = str(DB_PATH)
os.environ["THREASENSE_INSTANCE_DIR"] = str(TMP_DIR)
os.environ["THREASENSE_SECRETS_FILE"] = str(TMP_DIR / "secrets.env")
os.environ.pop("THREASENSE_HTTPS", None)
os.environ.pop("FLASK_DEBUG", None)
os.environ.pop("THREASENSE_DEBUG", None)
os.environ.pop("WERKZEUG_DEBUG_PIN", None)

CAPTAIN_PW = "Rt-Admin-2026!strong"
SECRETARY_PW = "Rt-Sec-2026!strong"
os.environ["THREASENSE_ADMIN_PASSWORD"] = CAPTAIN_PW
os.environ["THREASENSE_SECRETARY_PASSWORD"] = SECRETARY_PW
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
        print(f"  [{status}] {name}" + (f"  - {detail}" if detail else ""))


def check(name: str, secured: bool, detail: str = "") -> bool:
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
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', text(client.get(path)))
    return match.group(1) if match else None


def session_csrf(client) -> str | None:
    with client.session_transaction() as sess:
        return sess.get("_csrf_token")


def login(client, username: str, password: str):
    token = csrf_from(client)
    return client.post(
        "/",
        data={"csrf_token": token or "", "username": username, "password": password},
        headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
    )


def post_form(client, path: str, fields: dict, token: str | None = None, **kwargs):
    token = token if token is not None else session_csrf(client)
    data = {"csrf_token": token or "", **fields}
    return client.post(path, data=data, **kwargs)


def json_ok(resp) -> bool:
    try:
        return bool(json.loads(text(resp)).get("ok"))
    except (ValueError, AttributeError):
        return False


def ro_connect(path: Path = DB_PATH) -> sqlite3.Connection:
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only=ON")
    return con


print("=" * 72)
print(" ThreaSense offline red-team verification")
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
    record("PASS", "app imported and isolated database seeded for testing")
except Exception:
    record("VULN", "app imported and isolated database seeded for testing",
           traceback.format_exc(limit=3))
    raise SystemExit(1)

client = app.test_client()          # anonymous
captain = app.test_client()
secretary = app.test_client()

with app.app_context():
    admin = User.query.filter_by(username="admin").first()
    sec_user = User.query.filter_by(username="secretary").first()
    some_incident = Incident.query.order_by(Incident.id).first()
    some_resident = Resident.query.order_by(Resident.id).first()
    if not (admin and sec_user and some_incident and some_resident):
        record("VULN", "seeded records available for authorization checks")
        raise SystemExit(1)
    admin_id = admin.id
    sec_id = sec_user.id
    some_incident_id = some_incident.id
    incident_token = tsapp.enc_id(some_incident.id)
    resident_token = tsapp.enc_id(some_resident.id)
    resident_status_before = some_resident.status
check("seeded resident, incident and accounts available", True)

# Keep an application context for the ORM assertions in this harness. A real
# request pushes its own context; this one only serves the surrounding checks.
APP_CTX = app.app_context()
APP_CTX.push()

# ── 1. Anonymous attack surface ─────────────────────────────────────────────
area("anonymous attack surface")
for path in [
    "/dashboard", "/about", "/incidents", "/incidents/add", "/analytics",
    "/reports/monthly", "/report/pdf", "/audit", "/users", "/residents",
    "/incidents/import", "/residents/export", "/incidents/export",
    "/api/search?q=x", "/api/residents/suggest?q=x",
]:
    response = client.get(path, follow_redirects=False)
    check(f"anonymous GET {path} is refused",
          response.status_code in (301, 302, 401),
          f"HTTP {response.status_code}")

before_incidents = Incident.query.count()
r = client.post("/incidents/add", data={"incident_type": "Theft"})
check("anonymous state-changing POST is refused", r.status_code in (302, 401),
      f"HTTP {r.status_code}")
check("anonymous POST did not create an incident",
      Incident.query.count() == before_incidents,
      f"{before_incidents} -> {Incident.query.count()}")

# ── 2. Authentication and session handling ─────────────────────────────────
area("authentication and session handling")
tsapp.reset_login_limiter()
probe = app.test_client()
r = login(probe, "admin", "admin123")
check("legacy captain password admin123 is rejected", r.status_code == 401,
      f"HTTP {r.status_code}")
r = login(probe, "secretary", "sec123")
check("legacy secretary password sec123 is rejected", r.status_code == 401,
      f"HTTP {r.status_code}")
r = login(probe, "' OR '1'='1' --", "anything")
check("SQL injection in username does not authenticate", r.status_code == 401,
      f"HTTP {r.status_code}")
r = login(probe, "admin", "definitely-wrong-password")
check("wrong password is rejected", r.status_code == 401, f"HTTP {r.status_code}")

with app.app_context():
    db.session.add(User(
        username="inactive-probe",
        password=tsapp.generate_password_hash("Inactive-Probe-2026!"),
        role="secretary",
        full_name="Inactive Probe",
        is_active=False,
    ))
    db.session.commit()
r = login(app.test_client(), "inactive-probe", "Inactive-Probe-2026!")
check("inactive account cannot authenticate", r.status_code == 401,
      f"HTTP {r.status_code}")

fixation = app.test_client()
fixation.get("/", follow_redirects=False)
cookie_before = fixation.get_cookie("session")
before_value = cookie_before.value if cookie_before else None
r = login(fixation, "admin", CAPTAIN_PW)
cookie_after = fixation.get_cookie("session")
check("valid captain password authenticates", r.status_code == 200 and json_ok(r),
      f"HTTP {r.status_code}")
check("session identifier rotates on sign-in",
      bool(before_value) and bool(cookie_after) and cookie_after.value != before_value)
set_cookie = r.headers.get("Set-Cookie", "")
check("session cookie is HttpOnly", "HttpOnly" in set_cookie, set_cookie[:100])
check("session cookie is SameSite=Lax",
      "SameSite=Lax" in set_cookie or "SameSite=lax" in set_cookie, set_cookie[:100])

r = login(captain, "admin", CAPTAIN_PW)
check("captain client authenticated", r.status_code == 200 and json_ok(r),
      f"HTTP {r.status_code}")
r = login(secretary, "secretary", SECRETARY_PW)
check("secretary client authenticated", r.status_code == 200 and json_ok(r),
      f"HTTP {r.status_code}")
if not (json_ok(login(app.test_client(), "admin", CAPTAIN_PW))):
    raise SystemExit("Harness sign-in failed; check the seeded test passwords.")

tsapp.reset_login_limiter()
for attempt in range(1, 9):
    r = login(app.test_client(), "rate-limit-probe", "wrong-password")
    if r.status_code == 429:
        break
check("repeated failures trigger HTTP 429 throttling", r.status_code == 429,
      f"stopped after {attempt} attempt(s) with HTTP {r.status_code}")
tsapp.reset_login_limiter()

# ── 3. Role separation / authorization ──────────────────────────────────────
area("role separation and authorization")
for path in ("/audit", "/users", "/users/add"):
    r = secretary.get(path, follow_redirects=False)
    check(f"secretary cannot open captain-only {path}",
          r.status_code in (302, 403) and r.status_code != 200,
          f"HTTP {r.status_code}")

before_users = User.query.count()
r = post_form(secretary, "/users/add", {
    "username": "rbac-probe",
    "password": "Rbac-Probe-2026!",
    "confirm_password": SECRETARY_PW,
    "role": "secretary",
    "full_name": "RBAC Probe",
})
check("secretary cannot create a user", r.status_code in (302, 403),
      f"HTTP {r.status_code}")
check("secretary POST created no user", User.query.count() == before_users,
      f"{before_users} -> {User.query.count()}")

r = secretary.get(f"/users/edit/{tsapp.enc_id(admin_id)}", follow_redirects=False)
check("secretary cannot edit the captain account", r.status_code in (302, 403),
      f"HTTP {r.status_code}")

r = post_form(secretary, f"/users/deactivate/{tsapp.enc_id(admin_id)}", {
    "confirm_password": SECRETARY_PW,
})
check("secretary cannot deactivate the captain", r.status_code in (302, 403),
      f"HTTP {r.status_code}")
with app.app_context():
    still_active = db.session.get(User, admin_id).is_active
check("captain account remains active after secretary attempt", bool(still_active))

r = post_form(secretary, f"/residents/deactivate/{resident_token}", {
    "confirm_password": SECRETARY_PW,
})
check("secretary cannot deactivate a resident", r.status_code in (302, 403),
      f"HTTP {r.status_code}")
with app.app_context():
    status_now = db.session.get(Resident, tsapp.dec_id(resident_token)).status
check("resident status unchanged after secretary attempt", status_now == resident_status_before,
      f"{resident_status_before} -> {status_now}")

r = captain.get("/audit", follow_redirects=False)
check("captain can open the audit trail", r.status_code == 200, f"HTTP {r.status_code}")
r = captain.get("/users", follow_redirects=False)
check("captain can open user management", r.status_code == 200, f"HTTP {r.status_code}")

# ── 4. Object-reference / token tampering ──────────────────────────────────
area("object references and token tampering")
tampered = incident_token[:-1] + ("A" if incident_token[-1] != "A" else "B")
for label, path in [
    ("raw integer incident id", f"/incidents/view/{some_incident_id}"),
    ("malformed incident token", "/incidents/view/not-a-token"),
    ("tampered incident token", f"/incidents/view/{tampered}"),
    ("nonexistent incident id", f"/incidents/view/{tsapp.enc_id(999999)}"),
]:
    r = captain.get(path, follow_redirects=False)
    check(f"{label} does not resolve", r.status_code == 404, f"HTTP {r.status_code}")

r = captain.get(f"/residents/view/{tampered}", follow_redirects=False)
check("tampered resident token does not resolve", r.status_code == 404,
      f"HTTP {r.status_code}")
r = captain.get(f"/users/edit/{tampered}", follow_redirects=False)
check("tampered user token does not resolve", r.status_code == 404,
      f"HTTP {r.status_code}")

# ── 5. CSRF ────────────────────────────────────────────────────────────────
area("CSRF enforcement")
incident_payload = {
    "incident_type": "Theft",
    "zone": "Purok 1",
    "severity": "Low",
    "incident_date": "2026-11-01T10:00",
    "description": "CSRF probe",
    "complainant": "CSRF Probe",
}

before = Incident.query.count()
r = captain.post("/incidents/add", data=incident_payload)
check("POST without a CSRF token is refused", r.status_code in (302, 400),
      f"HTTP {r.status_code}")
check("POST without a token created no incident", Incident.query.count() == before,
      f"{before} -> {Incident.query.count()}")

r = post_form(captain, "/incidents/add", incident_payload, token="not-the-real-token")
check("POST with a forged CSRF token is refused", r.status_code in (302, 400),
      f"HTTP {r.status_code}")
check("forged token created no incident", Incident.query.count() == before,
      f"{before} -> {Incident.query.count()}")

anon_token = session_csrf(client)
r = post_form(captain, "/incidents/add", incident_payload, token=anon_token or "")
check("CSRF token from another session is refused", r.status_code in (302, 400),
      f"HTTP {r.status_code}")
check("cross-session token created no incident", Incident.query.count() == before,
      f"{before} -> {Incident.query.count()}")

r = post_form(captain, "/incidents/add", incident_payload)
check("POST with the session CSRF token succeeds", r.status_code in (302, 200),
      f"HTTP {r.status_code}")
check("valid CSRF token created the incident", Incident.query.count() == before + 1,
      f"{before} -> {Incident.query.count()}")

before_residents = Resident.query.count()
r = captain.post("/residents/add", data={"full_name": "No CSRF", "is_household_head": "yes"})
check("resident POST without a token is refused", r.status_code in (302, 400),
      f"HTTP {r.status_code}")
check("resident POST without a token created no record",
      Resident.query.count() == before_residents,
      f"{before_residents} -> {Resident.query.count()}")

r = captain.post(f"/residents/deactivate/{resident_token}", data={})
check("resident deactivation without a token is refused", r.status_code in (302, 400),
      f"HTTP {r.status_code}")

# ── 6. Injection and output handling ────────────────────────────────────────
area("injection and output handling")
r = captain.get("/api/search", query_string={
    "q": "' UNION SELECT username, password FROM user --"
})
check("SQL injection in search is handled", r.status_code == 200 and not has_traceback(r),
      f"HTTP {r.status_code}")
r = captain.get("/residents", query_string={"q": "' OR '1'='1"})
check("SQL injection in resident filter is handled",
      r.status_code == 200 and not has_traceback(r), f"HTTP {r.status_code}")
for marker in ("sqlite3.", "syntax error", "sqlalchemy.exc"):
    check(f"search response does not leak {marker}", marker not in text(r).lower())

xss_name = "<script>alert(1)</script> XSS Probe"
r = post_form(captain, "/residents/add", {
    "full_name": xss_name,
    "birthday": "1990-01-01",
    "gender": "Male",
    "civil_status": "Single",
    "contact": "09171234567",
    "address": "Test Address",
    "purok": "Purok 1",
    "is_household_head": "yes",
})
check("stored-XSS probe resident was created", r.status_code in (302, 200),
      f"HTTP {r.status_code}")
with app.app_context():
    xss_resident = Resident.query.order_by(Resident.id.desc()).first()
    xss_resident_token = tsapp.enc_id(xss_resident.id)
body = text(captain.get("/residents"))
check("resident list escapes stored script tags",
      xss_name not in body and "&lt;script&gt;alert(1)&lt;/script&gt;" in body)
body = text(captain.get(f"/residents/view/{xss_resident_token}"))
check("resident profile escapes stored script tags",
      xss_name not in body and "&lt;script&gt;alert(1)&lt;/script&gt;" in body)

tpl_name = "{{7*7}} Template Probe"
post_form(captain, "/residents/add", {
    "full_name": tpl_name,
    "birthday": "1991-02-02",
    "gender": "Female",
    "civil_status": "Single",
    "contact": "09171234568",
    "address": "Test Address",
    "purok": "Purok 2",
    "is_household_head": "yes",
})
body = text(captain.get("/residents"))
check("server-side template syntax is not evaluated",
      "{{7*7}}" in body and "49 Template Probe" not in body)

inc_xss = "<img src=x onerror=alert(2)> Stored XSS"
r = post_form(captain, "/incidents/add", {
    "incident_type": "Theft",
    "zone": "Purok 1",
    "severity": "Low",
    "incident_date": "2026-11-02T10:00",
    "description": inc_xss,
    "complainant": "Incident XSS Probe",
})
check("stored-XSS incident was created", r.status_code in (302, 200),
      f"HTTP {r.status_code}")
with app.app_context():
    xss_incident = Incident.query.order_by(Incident.id.desc()).first()
    xss_incident_token = tsapp.enc_id(xss_incident.id)
body = text(captain.get(f"/incidents/view/{xss_incident_token}"))
check("incident view escapes stored HTML",
      inc_xss not in body and "&lt;img" in body)

formula_name = '=HYPERLINK("http://evil.example","click") Formula Probe'
post_form(captain, "/residents/add", {
    "full_name": formula_name,
    "birthday": "1992-03-03",
    "gender": "Male",
    "civil_status": "Single",
    "contact": "09171234569",
    "address": "Test Address",
    "purok": "Purok 3",
    "is_household_head": "yes",
})
export = captain.get("/residents/export")
rows = list(csv.reader(io.StringIO(text(export))))
formula_cells = [cell for row in rows for cell in row if "HYPERLINK" in cell]
check("CSV export neutralises formula-leading cells",
      bool(formula_cells) and all(cell.startswith("'") for cell in formula_cells),
      formula_cells[0][:40] if formula_cells else "probe row missing")

# ── 7. Uploads and path traversal ──────────────────────────────────────────
area("uploads, traversal and request limits")
traversal = captain.post(
    "/incidents/import",
    data={
        "csrf_token": session_csrf(captain) or "",
        "csv_file": (io.BytesIO(b"Blotter No,Incident Type\n"), "../../evil.csv"),
    },
    content_type="multipart/form-data",
)
check("path-traversal upload filename is accepted but never written",
      traversal.status_code in (302, 200)
      and not (TMP_DIR / "evil.csv").exists()
      and not (BASE_DIR / "evil.csv").exists(),
      f"HTTP {traversal.status_code}")

wrong_type = captain.post(
    "/incidents/import",
    data={
        "csrf_token": session_csrf(captain) or "",
        "csv_file": (io.BytesIO(b"not a csv"), "payload.txt"),
    },
    content_type="multipart/form-data",
)
check("non-CSV upload is rejected", wrong_type.status_code in (302, 400)
      and not has_traceback(wrong_type), f"HTTP {wrong_type.status_code}")

bad_encoding = captain.post(
    "/incidents/import",
    data={
        "csrf_token": session_csrf(captain) or "",
        "csv_file": (io.BytesIO(b"\xff\xfe\x00bad"), "bad.csv"),
    },
    content_type="multipart/form-data",
)
check("invalid-encoding CSV fails gracefully",
      bad_encoding.status_code in (302, 400) and not has_traceback(bad_encoding),
      f"HTTP {bad_encoding.status_code}")

oversized = captain.post(
    "/incidents/import",
    data={
        "csrf_token": session_csrf(captain) or "",
        "csv_file": (io.BytesIO(b"a" * (16 * 1024 * 1024 + 10)), "large.csv"),
    },
    content_type="multipart/form-data",
)
check("oversized upload is rejected with HTTP 413", oversized.status_code == 413,
      f"HTTP {oversized.status_code}")

# ── 8. Headers, cache and disclosure ────────────────────────────────────────
area("headers, cache and information disclosure")
anon = client.get("/", follow_redirects=False)
for header, expected in [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Referrer-Policy", "same-origin"),
    ("Permissions-Policy", "geolocation"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
]:
    value = anon.headers.get(header, "")
    check(f"{header} is set", bool(value) and expected.lower() in value.lower(),
          value or "missing")
csp = anon.headers.get("Content-Security-Policy", "")
check("Content-Security-Policy restricts sources",
      bool(csp) and ("default-src" in csp or "script-src" in csp), csp[:100])
hsts = anon.headers.get("Strict-Transport-Security")
info("Strict-Transport-Security", hsts or "absent over plain HTTP (expected)")

cache = captain.get("/dashboard").headers.get("Cache-Control", "")
check("authenticated pages are marked no-store", "no-store" in cache.lower(),
      cache or "Cache-Control missing")

for path in (
    "/instance/threaSense.db", "/secrets.env", "/app.py", "/backup.py",
    "/collect_bundle.py", "/bundles/",
    "/backups/", "/.git/config", "/console", "/static/../app.py",
    "/static/..%2fapp.py",
):
    r = client.get(path, follow_redirects=False)
    check(f"sensitive path is not served: {path}", r.status_code == 404,
          f"HTTP {r.status_code}")

r = captain.get("/incidents/view/not-a-token", follow_redirects=False)
check("error responses do not expose a traceback",
      r.status_code == 404 and not has_traceback(r), f"HTTP {r.status_code}")

r = client.open("/dashboard", method="TRACE")
check("TRACE is rejected", r.status_code in (405, 501), f"HTTP {r.status_code}")

r = client.get("/", headers={"Host": "evil.example"}, follow_redirects=False)
check("Host header is not reflected into links", "evil.example" not in text(r),
      f"HTTP {r.status_code}")

# ── 9. Cryptography and session invalidation ───────────────────────────────
area("cryptography and session invalidation")
con = ro_connect()
try:
    user_row = con.execute("SELECT username, password FROM user LIMIT 1").fetchone()
    check("passwords use a slow hash, never plaintext",
          bool(user_row) and user_row["password"].startswith(("scrypt:", "pbkdf2:")),
          user_row["password"].split(":")[0] if user_row else "no user")
    resident_row = con.execute(
        "SELECT full_name FROM resident WHERE full_name IS NOT NULL LIMIT 1").fetchone()
    check("resident PII is Fernet ciphertext at rest",
          bool(resident_row) and str(resident_row["full_name"]).startswith("gAAAA"),
          str(resident_row["full_name"])[:12] if resident_row else "no resident")
    incident_row = con.execute(
        "SELECT complainant FROM incident WHERE complainant IS NOT NULL LIMIT 1").fetchone()
    check("incident PII is Fernet ciphertext at rest",
          bool(incident_row) and str(incident_row["complainant"]).startswith("gAAAA"),
          str(incident_row["complainant"])[:12] if incident_row else "no incident")
finally:
    con.close()

encryption_key = tsapp._SECRETS.get("ENCRYPTION_KEY", "")
cookie = captain.get_cookie("session")
check("session cookie does not contain the encryption key",
      bool(cookie) and encryption_key not in cookie.value,
      "cookie is signed and opaque")

with app.app_context():
    login_events = AuditLog.query.filter_by(action="LOGIN").count()
check("authentication events are written to the audit trail", login_events > 0,
      f"{login_events} LOGIN event(s)")

logout_client = app.test_client()
login(logout_client, "admin", CAPTAIN_PW)
token = session_csrf(logout_client)
r = logout_client.post("/logout", data={"csrf_token": token or ""})
check("logout succeeds", r.status_code in (302, 200), f"HTTP {r.status_code}")
r = logout_client.get("/dashboard", follow_redirects=False)
check("session cannot access the dashboard after logout",
      r.status_code in (302, 401), f"HTTP {r.status_code}")

with app.app_context():
    sec = db.session.get(User, sec_id)
    sec.auth_version = (sec.auth_version or 0) + 1
    db.session.commit()
r = secretary.get("/dashboard", follow_redirects=False)
check("password/auth version change invalidates existing sessions",
      r.status_code in (302, 401), f"HTTP {r.status_code}")

# ── 10. Backup and restore integrity ───────────────────────────────────────
area("backup and restore")
import backup as backup_mod

backup_dir = TMP_DIR / "redteam_backups"
try:
    snapshot = backup_mod.make_snapshot(DB_PATH, backup_dir)
    backup_mod.verify(snapshot, DB_PATH)
    check("VACUUM INTO snapshot is created and verified", snapshot.exists(),
          str(snapshot.name))
    live_counts = backup_mod.counts(DB_PATH)
    snap_counts = backup_mod.counts(snapshot)
    check("snapshot row counts match the live database", live_counts == snap_counts,
          f"{live_counts} vs {snap_counts}")
    restored = TMP_DIR / "restored.db"
    shutil.copy2(snapshot, restored)
    with sqlite3.connect(str(restored)) as restored_con:
        integrity = restored_con.execute("PRAGMA integrity_check").fetchone()[0]
    check("restored snapshot passes integrity_check", integrity == "ok", integrity)
    check("restored snapshot keeps user records",
          backup_mod.counts(restored)["user"] >= 2,
          str(backup_mod.counts(restored)))
except Exception:
    record("VULN", "backup and restore", traceback.format_exc(limit=3))

# ── 11. Source and dependency hygiene ──────────────────────────────────────
area("source and dependency hygiene")
gitignore = BASE_DIR / ".gitignore"
if gitignore.exists():
    body = gitignore.read_text(encoding="utf-8", errors="replace")
    missing = [item for item in ("instance/", "backups/", "*.db", "*.env", "*.key")
               if item not in body]
    check(".gitignore excludes data, backups and secrets", not missing,
          ", ".join(missing) or "all present")

try:
    tracked = subprocess.run(
        ["git", "-C", str(BASE_DIR), "ls-files"],
        capture_output=True, text=True, timeout=20,
    )
    if tracked.returncode == 0:
        sensitive = [
            line for line in tracked.stdout.splitlines()
            if line.endswith((".db", ".db-wal", ".db-shm", ".env", ".key"))
            or line.startswith("backups/") or line.startswith("instance/")
        ]
        check("no database, secret or backup is tracked by git", not sensitive,
              ", ".join(sensitive[:5]) or "none")
    else:
        info("git tracked-file check skipped", "not a git checkout")
except (OSError, subprocess.SubprocessError):
    info("git tracked-file check skipped", "git not available")

requirements = BASE_DIR / "requirements.txt"
if requirements.exists():
    unpinned = []
    for raw in requirements.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(("-", "git+")):
            continue
        if "==" not in line:
            unpinned.append(line)
    check("requirements.txt is fully pinned", not unpinned,
          ", ".join(unpinned[:5]) or "all pinned")

app_source = (BASE_DIR / "app.py").read_text(encoding="utf-8", errors="replace")
hardcoded = [
    password for password in ("admin123", "sec123")
    if re.search(rf"password\s*=\s*['\"]{re.escape(password)}['\"]", app_source)
]
check("app.py contains no hardcoded default password", not hardcoded,
      ", ".join(hardcoded) or "none")

# ── 12. Production-safe demo-data gate ─────────────────────────────────────
area("production-safe demo-data gate")
check("demo seeding is opt-in for this harness", Resident.query.count() >= 30,
      f"{Resident.query.count()} residents with THREASENSE_SEED_DEMO=1")

gate_dir = TMP_DIR / "seed_gate"
gate_dir.mkdir()
gate_db = gate_dir / "threaSense.db"
gate_env = os.environ.copy()
gate_env.pop("THREASENSE_SEED_DEMO", None)
gate_env.pop("SECRET_KEY", None)
gate_env.pop("ENCRYPTION_KEY", None)
gate_env.update({
    "THREASENSE_DB_PATH": str(gate_db),
    "THREASENSE_INSTANCE_DIR": str(gate_dir),
    "THREASENSE_SECRETS_FILE": str(gate_dir / "secrets.env"),
    "THREASENSE_ADMIN_PASSWORD": CAPTAIN_PW,
    "THREASENSE_SECRETARY_PASSWORD": SECRETARY_PW,
    "PYTHONPATH": str(BASE_DIR),
})
gate_code = (
    "import app as tsapp\n"
    "tsapp.init_db()\n"
    "print('GATE-OK')\n"
)
try:
    gate = subprocess.run(
        [sys.executable, "-c", gate_code],
        cwd=str(BASE_DIR), env=gate_env, capture_output=True, text=True, timeout=120,
    )
    check("fresh production-style startup exits cleanly", gate.returncode == 0,
          (gate.stderr or gate.stdout)[-200:])
    check("startup reports that demo data was skipped",
          "Demo data skipped" in gate.stdout, gate.stdout.strip()[-160:])
    con = ro_connect(gate_db)
    try:
        gate_residents = con.execute("SELECT COUNT(*) FROM resident").fetchone()[0]
        gate_incidents = con.execute("SELECT COUNT(*) FROM incident").fetchone()[0]
        gate_users = con.execute("SELECT COUNT(*) FROM user").fetchone()[0]
    finally:
        con.close()
    check("fresh install has no demo residents", gate_residents == 0,
          f"{gate_residents}")
    check("fresh install has no demo incidents", gate_incidents == 0,
          f"{gate_incidents}")
    check("fresh install still creates the two accounts", gate_users == 2,
          f"{gate_users}")
except (OSError, subprocess.SubprocessError):
    record("VULN", "production seed gate", traceback.format_exc(limit=3))

# ── Summary ────────────────────────────────────────────────────────────────
vulns = [r for r in RESULTS if r["status"] == "VULN"]
passes = [r for r in RESULTS if r["status"] == "PASS"]
infos = [r for r in RESULTS if r["status"] == "INFO"]

print("\n" + "=" * 72)
print(" OWASP-aligned areas exercised")
areas = {}
for result in RESULTS:
    areas.setdefault(result["area"], {"PASS": 0, "VULN": 0})
    areas[result["area"]][result["status"]] = areas[result["area"]].get(result["status"], 0) + 1
for name, stats in areas.items():
    print(f"  {name:<42} {stats.get('PASS', 0):>3} PASS  {stats.get('VULN', 0):>3} VULN")
print("-" * 72)
print(f" TOTAL: {len(passes)} PASS, {len(vulns)} VULN, {len(infos)} INFO")
if vulns:
    print("\n Findings:")
    for finding in vulns:
        print(f"  [VULN] {finding['area']} / {finding['name']}")
        if finding["detail"]:
            print(f"         {finding['detail']}")
print("=" * 72)
print(" Internal adversarial regression suite. Not a third-party certification.")
print("=" * 72)

sys.exit(1 if vulns else 0)
