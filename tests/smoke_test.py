"""ThreaSense smoke test.

Runs the real Flask app against a throwaway COPY of the database, exercises
every route as an anonymous visitor, as the Captain (admin) and as the
Secretary, and exercises the write flows (incident, resident, household,
user management, CSV import/export, PDF).

The original instance/threaSense.db is never modified: it is copied with the
SQLite backup API (which includes committed WAL content) into a temp folder.

Usage:
    python smoke_test.py            # full run, prints PASS/FAIL report
    python smoke_test.py --verbose  # also print every passing check

Exit code: 0 if no failures, 1 otherwise.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import traceback
from datetime import datetime, timedelta
from pathlib import Path
from collections import Counter

BASE_DIR = Path(__file__).resolve().parents[1]
SOURCE_DB = Path(os.environ.get("THREASENSE_DB_PATH") or (BASE_DIR / "instance" / "threaSense.db"))

VERBOSE = "--verbose" in sys.argv

# ── Prepare an isolated copy of the database BEFORE importing app.py ─────────
TMP_DIR = Path(tempfile.mkdtemp(prefix="threasense_smoke_"))
COPY_DB = TMP_DIR / "threaSense.db"


def copy_database(src: Path, dst: Path) -> None:
    src_con = sqlite3.connect(str(src))
    try:
        dst_con = sqlite3.connect(str(dst))
        try:
            src_con.backup(dst_con)
        finally:
            dst_con.close()
    finally:
        src_con.close()


def reset_test_accounts(db_path: Path) -> None:
    """Pin the two built-in accounts to test-only passwords.

    The live database may already have rotated passwords, so the temp copy is
    normalised before the app loads. Only the throwaway copy is changed; the
    live instance/threaSense.db is never opened for writing.
    """
    from werkzeug.security import generate_password_hash
    con = sqlite3.connect(str(db_path))
    try:
        for username, password in (("admin", "admin12345"), ("secretary", "sec1234567")):
            con.execute(
                "UPDATE user SET password = ?, auth_version = auth_version + 1 "
                "WHERE username = ?",
                (generate_password_hash(password), username),
            )
        con.commit()
    finally:
        con.close()


def find_secrets_file() -> Path | None:
    """Locate the secrets file that matches the source database, if any."""
    explicit = os.environ.get("THREASENSE_SECRETS_FILE")
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.exists():
            return candidate
    programdata = os.environ.get("PROGRAMDATA")
    if programdata:
        candidate = Path(programdata) / "ThreaSense" / "secrets.env"
        if candidate.exists():
            return candidate
    candidate = BASE_DIR / "instance" / "secrets.env"
    if candidate.exists():
        return candidate
    return None


if SOURCE_DB.exists():
    copy_database(SOURCE_DB, COPY_DB)
    reset_test_accounts(COPY_DB)
    secrets_file = find_secrets_file()
    if secrets_file:
        shutil.copy2(secrets_file, TMP_DIR / "secrets.env")
        print(f"[smoke] Secrets : {secrets_file}")
    else:
        print("[smoke] Secrets : none found; a fresh key will be generated")
else:
    # No local instance database: init_db() creates and seeds a demo database.
    sqlite3.connect(str(COPY_DB)).close()
    print("[smoke] Database: none found; creating a synthetic demo database")

os.environ["THREASENSE_DB_PATH"] = str(COPY_DB)
os.environ["THREASENSE_INSTANCE_DIR"] = str(TMP_DIR)
os.environ.pop("THREASENSE_HTTPS", None)
if (TMP_DIR / "secrets.env").exists():
    os.environ["THREASENSE_SECRETS_FILE"] = str(TMP_DIR / "secrets.env")

# The copied live database already contains the admin/secretary accounts this
# suite signs in with. If a fresh database has to be seeded instead, supply the
# same legacy test credentials so the existing functional checks still apply.
os.environ.setdefault("THREASENSE_ADMIN_PASSWORD", "admin12345")
os.environ.setdefault("THREASENSE_SECRETARY_PASSWORD", "sec1234567")
# Only relevant when there is no live database to copy: a fresh install is
# seeded with demo records so the functional checks have data to exercise.
os.environ.setdefault("THREASENSE_SEED_DEMO", "1")

sys.path.insert(0, str(BASE_DIR))

# ── Report plumbing ──────────────────────────────────────────────────────────
RESULTS: list[dict] = []
_current_area = "general"


def area(name: str) -> None:
    global _current_area
    _current_area = name
    print(f"\n--- {name} " + "-" * max(0, 58 - len(name)))


def record(ok: bool, name: str, detail: str = "", warn: bool = False) -> None:
    status = "WARN" if warn else ("PASS" if ok else "FAIL")
    RESULTS.append({"status": status, "area": _current_area, "name": name, "detail": detail})
    if VERBOSE or status != "PASS":
        line = f"  [{status}] {name}"
        if detail:
            line += f"  — {detail}"
        print(line)


def check(name: str, condition: bool, detail: str = "") -> bool:
    record(bool(condition), name, detail)
    return bool(condition)


def warn(name: str, detail: str) -> None:
    record(True, name, detail, warn=True)


def ok_response(resp, expected: int, name: str, require_html: bool = False) -> bool:
    good = resp.status_code == expected
    detail = f"HTTP {resp.status_code}, expected {expected}"
    if good and resp.data:
        text = resp.data.decode("utf-8", "ignore")
        if "Traceback (most recent call last)" in text:
            good = False
            detail += "; response contains a traceback"
        if require_html and "<html" not in text.lower():
            good = False
            detail += "; response is not HTML"
    record(good, name, detail)
    return good


def redirects_to(resp, location: str) -> bool:
    return resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location", "").endswith(location)


def redirects_to_resident(resp, resident_id: int) -> bool:
    """Compare by decrypted ID: enc_id() uses a random IV, so two encodings of
    the same resident never produce the same URL token."""
    loc = resp.headers.get("Location", "")
    prefix = "/residents/view/"
    if resp.status_code not in (301, 302, 303, 307, 308) or prefix not in loc:
        return False
    return tsapp.dec_id(loc.split(prefix, 1)[1]) == resident_id


def login(client, username: str, password: str):
    return client.post("/", data={"username": username, "password": password}, follow_redirects=False)


def login_json(client, username: str, password: str):
    return client.post(
        "/",
        data={"username": username, "password": password},
        headers={"X-Requested-With": "XMLHttpRequest", "Accept": "application/json"},
        follow_redirects=False,
    )


CSRF = "smoke-csrf-token"


def enable_csrf(client):
    """Give the test client a known CSRF token and inject it into every POST."""
    with client.session_transaction() as sess:
        sess["_csrf_token"] = CSRF
    original_post = client.post

    def post(path, **kwargs):
        data = kwargs.get("data")
        if hasattr(data, "items"):
            data = dict(data)
        if isinstance(data, dict):
            data.setdefault("csrf_token", CSRF)
            kwargs["data"] = data
        else:
            kwargs["data"] = {"csrf_token": CSRF}
        return original_post(path, **kwargs)

    client.post = post
    return client


# ── Import the application ──────────────────────────────────────────────────
print("=" * 72)
print(" ThreaSense smoke test")
print(f" source DB : {SOURCE_DB}")
print(f" temp copy : {COPY_DB}")
print(f" python    : {sys.version.split()[0]}")
print("=" * 72)

area("startup / configuration")
try:
    import app as tsapp
    app = tsapp.app
    db = tsapp.db
    User = tsapp.User
    Incident = tsapp.Incident
    Resident = tsapp.Resident
    AuditLog = tsapp.AuditLog
    record(True, "app.py imports cleanly")
except Exception:
    record(False, "app.py imports cleanly", traceback.format_exc(limit=3))
    print("\nFATAL: cannot continue without importing app.py")
    sys.exit(1)

check("SECRET_KEY is present", bool(app.secret_key), f"{len(str(app.secret_key))} chars")
check("database points at temp copy", str(COPY_DB).replace("\\", "/") in app.config["SQLALCHEMY_DATABASE_URI"],
      app.config["SQLALCHEMY_DATABASE_URI"])
check("MAX_CONTENT_LENGTH set", app.config.get("MAX_CONTENT_LENGTH") == 16 * 1024 * 1024)

# init_db() is idempotent; call it like the real startup path does.
try:
    tsapp.init_db()
    record(True, "init_db() runs on existing database")
except Exception:
    record(False, "init_db() runs on existing database", traceback.format_exc(limit=3))

import contextlib
import csv

# The real startup path calls startup_self_check(), which opens its own app
# context and verifies the encryption key before the server starts.
_out = io.StringIO()
_startup_ok = True
try:
    with contextlib.redirect_stdout(_out):
        tsapp.startup_self_check()
except SystemExit as exc:
    _startup_ok = False
    _out.write(f"SystemExit: {exc}")
except Exception:
    _startup_ok = False
    _out.write(traceback.format_exc(limit=3))
_out_text = _out.getvalue()
check("encryption self-check runs at startup", _startup_ok, _out_text.strip()[:160])
check("startup does not flag the strong test passwords", "default password" not in _out_text.lower(),
      _out_text.strip()[:160])

# And prove the key does decrypt real records when a context IS available.
try:
    with app.app_context():
        tsapp.verify_encryption()
    record(True, "verify_encryption() accepts current key (inside app context)")
except SystemExit as exc:
    record(False, "verify_encryption() accepts current key (inside app context)", f"SystemExit: {exc}")
except Exception:
    record(False, "verify_encryption() accepts current key (inside app context)", traceback.format_exc(limit=3))

# ── Pick real records to use in tests ───────────────────────────────────────
with app.app_context():
    admin = User.query.filter_by(username="admin").first()
    secretary = User.query.filter_by(username="secretary").first()
    sample_inc = Incident.query.order_by(Incident.id).first()
    sample_res = Resident.query.order_by(Resident.id).first()
    admin_token = tsapp.enc_id(admin.id) if admin else ""
    secretary_token = tsapp.enc_id(secretary.id) if secretary else ""
    inc_token = tsapp.enc_id(sample_inc.id) if sample_inc else ""
    res_token = tsapp.enc_id(sample_res.id) if sample_res else ""
    resident_count_before = Resident.query.count()
    incident_count_before = Incident.query.count()
    user_count_before = User.query.count()

check("seeded admin account exists", admin is not None)
check("seeded secretary account exists", secretary is not None)
check("sample incident exists", sample_inc is not None)
check("sample resident exists", sample_res is not None)
check("sample incident decrypts via ORM", bool(sample_inc and sample_inc.complainant),
      (sample_inc.complainant or "")[:40] if sample_inc else "")

# ── Template / static asset inspection ──────────────────────────────────────
area("templates and static assets")
templates = sorted((BASE_DIR / "templates").glob("*.html"))
check("template folder populated", len(templates) >= 15, f"{len(templates)} templates")

for asset in [
    "static/app.css",
    "static/app.js",
    "static/analytics.js",
    "static/vendor/bootstrap.min.css",
    "static/vendor/bootstrap.bundle.min.js",
    "static/vendor/chart.umd.min.js",
    "static/logos/threasense.png",
    "static/logos/barangay.png",
    "static/logos/barangay_seal.png",
    "static/logos/dilg.png",
]:
    check(f"asset present: {asset}", (BASE_DIR / asset).exists())

# ── Anonymous visitor ───────────────────────────────────────────────────────
area("anonymous access")
anon = enable_csrf(app.test_client())
ok_response(anon.get("/"), 200, "GET / (login page)", require_html=True)
check("GET /dashboard redirects to login", redirects_to(anon.get("/dashboard"), "/"))
check("GET /residents redirects to login", redirects_to(anon.get("/residents"), "/"))
check("GET /users redirects to login", redirects_to(anon.get("/users"), "/"))
check("GET /api/search redirects to login", redirects_to(anon.get("/api/search?q=ju"), "/"))
ok_response(anon.get("/static/app.css"), 200, "GET /static/app.css")
ok_response(anon.get("/console"), 404, "GET /console is 404 (debugger off)")
_login_page = anon.get("/")
check("baseline security headers are present",
      _login_page.headers.get("X-Content-Type-Options") == "nosniff"
      and _login_page.headers.get("X-Frame-Options") in ("SAMEORIGIN", "DENY"),
      str(dict(_login_page.headers)))

# ── Login / logout ──────────────────────────────────────────────────────────
area("authentication")
bad = anon.post("/", data={"username": "admin", "password": "definitely-wrong"}, follow_redirects=False)
check("wrong password is rejected (no redirect)", bad.status_code == 200, f"HTTP {bad.status_code}")
bad_json = login_json(enable_csrf(app.test_client()), "admin", "definitely-wrong")
check("wrong password returns 401 JSON for XHR", bad_json.status_code == 401, f"HTTP {bad_json.status_code}")

captain = enable_csrf(app.test_client())
resp = login_json(captain, "admin", "admin12345")
body = resp.get_json(silent=True) or {}
check("admin login via XHR returns ok", resp.status_code == 200 and body.get("ok") is True,
      f"HTTP {resp.status_code}, body={body}")
check("login response contains dashboard target", (body.get("next") or "").endswith("/dashboard"),
      str(body.get("next")))
set_cookie = resp.headers.get("Set-Cookie", "")
check("session cookie is HttpOnly", "HttpOnly" in set_cookie, set_cookie.split(";")[0])
check("session cookie is SameSite=Lax", "SameSite=Lax" in set_cookie)
ok_response(captain.get("/dashboard"), 200, "admin dashboard after login", require_html=True)

secretary_client = enable_csrf(app.test_client())
resp = login(secretary_client, "secretary", "sec1234567")
check("secretary login redirects to dashboard", redirects_to(resp, "/dashboard"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
ok_response(secretary_client.get("/dashboard"), 200, "secretary dashboard after login", require_html=True)

# ── Captain: every page should render ───────────────────────────────────────
area("captain (admin) — page coverage")
captain_pages = [
    ("GET /dashboard", "/dashboard"),
    ("GET /incidents", "/incidents"),
    ("GET /incidents?status=Open&severity=High&q=theft", "/incidents?status=Open&severity=High&q=theft"),
    ("GET /incidents?page=9999", "/incidents?page=9999"),
    ("GET /incidents/add", "/incidents/add"),
    ("GET /analytics", "/analytics"),
    ("GET /reports/monthly", "/reports/monthly"),
    ("GET /reports/monthly?year=2025&month=2", "/reports/monthly?year=2025&month=2"),
    ("GET /audit", "/audit"),
    ("GET /users", "/users"),
    ("GET /users/add", "/users/add"),
    ("GET /residents", "/residents"),
    ("GET /residents?q=juan&purok=Purok%201", "/residents?q=juan&purok=Purok%201"),
    ("GET /residents/add", "/residents/add"),
    ("GET /incidents/import", "/incidents/import"),
    ("GET /about", "/about"),
    ("GET /api/search?q=juan", "/api/search?q=juan"),
    ("GET /api/residents/suggest?q=juan", "/api/residents/suggest?q=juan"),
    ("GET /api/residents/heads?q=", "/api/residents/heads?q="),
]
for label, path in captain_pages:
    resp = captain.get(path)
    ok_response(resp, 200, label, require_html=path not in (
        "/api/search?q=juan", "/api/residents/suggest?q=juan", "/api/residents/heads?q="))

# Purok breakdown: visible at the top of the incidents page, with hover content.
resp = captain.get("/incidents")
_inc_html = resp.data.decode("utf-8", "ignore")
check("incident page shows a purok breakdown", "Incidents by purok" in _inc_html
      and "ts-purok-card" in _inc_html)
check("purok breakdown includes incident-type rows", "ts-purok-type-row" in _inc_html)
check("purok cards are hover-enabled", "data-ts-purok-pop" in _inc_html)
check("pages include a skip-to-content link", "Skip to main content" in _inc_html
      and 'id="ts-main"' in _inc_html)
check("incident filters have accessible names",
      'aria-label="Filter by status"' in _inc_html
      and 'aria-label="Filter by severity"' in _inc_html
      and 'aria-label="Filter by incident type"' in _inc_html)
resp = captain.get("/incidents?purok=Purok%206")
_filter_html = resp.data.decode("utf-8", "ignore")
check("active purok filter survives the filter form",
      'name="purok" value="Purok 6"' in _filter_html)
check("active purok filter is visible to the user",
      "Purok: Purok 6" in _filter_html)

# Dashboard "Open cases" includes Ongoing, and "Resolved" includes Closed.
with app.app_context():
    _status_counts = Counter(i.status for i in Incident.query.all())
_dash_html = captain.get("/dashboard").data.decode("utf-8", "ignore")
_open_m = re.search(r'fw-semibold">Open cases</div>[\s\S]*?data-count="(\d+)"', _dash_html)
_res_m = re.search(r'fw-semibold">Resolved</div>[\s\S]*?data-count="(\d+)"', _dash_html)
check("dashboard 'Open cases' includes Ongoing",
      _open_m and int(_open_m.group(1)) == _status_counts.get("Open", 0) + _status_counts.get("Ongoing", 0),
      _open_m.group(1) if _open_m else "not found")
check("dashboard 'Resolved' includes Closed",
      _res_m and int(_res_m.group(1)) == _status_counts.get("Resolved", 0) + _status_counts.get("Closed", 0),
      _res_m.group(1) if _res_m else "not found")
if sample_inc and sample_inc.zone:
    from urllib.parse import quote as _quote
    with app.app_context():
        _zone_total = Incident.query.filter_by(zone=sample_inc.zone).count()
    _zone_url = f"/incidents?purok={_quote(sample_inc.zone)}"
    resp = captain.get(_zone_url)
    _zone_html = resp.data.decode("utf-8", "ignore")
    check("purok card filters the incident list", resp.status_code == 200
          and "is-active" in _zone_html and f"{_zone_total} record" in _zone_html,
          f"{sample_inc.zone}: {_zone_total} record(s)")

# ── Offline machine-learning forecast ──────────────────────────────────────
area("forecasting — offline ML outlook and fallback")
import forecasting

check("forecasting module exposes build_forecast", hasattr(forecasting, "build_forecast"))
if forecasting.ML_AVAILABLE:
    record(True, "scikit-learn is available to the app",
           "numpy + scikit-learn imported in-process")
else:
    warn("scikit-learn is unavailable; rule-based fallback active",
         forecasting.ML_IMPORT_ERROR)

with app.app_context():
    _ml = tsapp.ml_threat_forecast()
check("forecast payload is safe to render",
      isinstance(_ml, dict) and "available" in _ml, str(_ml)[:160])

# Regression: incident_date is naive PHT, created_at is naive UTC. Passing the
# first through as_ph_time() would add eight hours and can move an incident
# into the next day/month.
_pht_incident = datetime(2026, 10, 31, 23, 30)
_utc_fallback = datetime(2026, 10, 31, 15, 30)  # 23:30 PHT
check("naive incident_date is kept as Philippine wall-clock time",
      tsapp.incident_local_time(_pht_incident, None) == _pht_incident,
      str(tsapp.incident_local_time(_pht_incident, None)))
check("late-evening incident is not shifted into the next month",
      forecasting._month_key(tsapp.incident_local_time(_pht_incident, None))
      == (2026, 10),
      str(forecasting._month_key(tsapp.incident_local_time(_pht_incident, None))))
check("UTC created_at fallback is converted to Philippine time",
      tsapp.incident_local_time(None, _utc_fallback).strftime("%Y-%m-%d %H:%M")
      == "2026-10-31 23:30",
      str(tsapp.incident_local_time(None, _utc_fallback)))
_blank_incident_date = tsapp.parse_incident_datetime("")
check("blank incident date falls back to Philippine wall-clock time",
      abs((_blank_incident_date - tsapp.phtnow()).total_seconds()) < 120,
      str(_blank_incident_date))
check("provided incident date is parsed without a timezone shift",
      tsapp.parse_incident_datetime("2026-10-31T23:30")
      == datetime(2026, 10, 31, 23, 30),
      str(tsapp.parse_incident_datetime("2026-10-31T23:30")))

if _ml.get("available"):
    _level_rank = {"LOW": 0, "MODERATE": 1, "HIGH": 2, "CRITICAL": 3}
    check("forecast covers every purok",
          [z["zone"] for z in _ml["zones"]] == tsapp.ZONES,
          f"{len(_ml['zones'])} puroks")
    check("barangay level is the highest purok level, not a summed total",
          _level_rank.get(_ml["barangay_level"], -1)
          == max(_level_rank.get(z["level"], -1) for z in _ml["zones"]),
          f"{_ml['barangay_level']} vs {[z['level'] for z in _ml['zones']]}")
    check("forecast records honest confidence",
          _ml["confidence"] in ("LOW", "MEDIUM", "HIGH"), _ml["confidence"])
    check("forecast exposes its complete-month cutoff and target",
          bool(_ml.get("data_cutoff")) and bool(_ml.get("target_month")),
          f"{_ml.get('data_cutoff')} -> {_ml.get('target_month')}")
    check("forecast compares against a simple baseline",
          _ml.get("baseline") in forecasting.BASELINES
          and isinstance(_ml.get("skill_score"), float)
          and isinstance(_ml.get("beat_baseline"), bool),
          f"{_ml.get('baseline')} / skill {_ml.get('skill_score')}")
    check("forecast publishes prediction ranges",
          all("count_low" in z and "count_high" in z
              and z["count_low"] <= z["predicted_count"] <= z["count_high"]
              for z in _ml["zones"]),
          f"±{_ml.get('interval_halfwidth_count')} incidents")
    check("forecast keeps scores coherent with counts",
          all((z["predicted_score"] == 0 if z["predicted_count"] == 0
               else z["predicted_count"] <= z["predicted_score"]
               <= 4 * z["predicted_count"])
              for z in _ml["zones"]),
          str([(z["predicted_count"], z["predicted_score"])
               for z in _ml["zones"]]))

_dash_html = captain.get("/dashboard").data.decode("utf-8", "ignore")
check("dashboard renders the AI threat forecast card", "AI threat forecast" in _dash_html)
if _ml.get("available"):
    check("dashboard shows the selected model", _ml["model_name"] in _dash_html, _ml["model_name"])
    check("dashboard shows the barangay outlook level", _ml["barangay_level"] in _dash_html,
          _ml["barangay_level"])
    check("dashboard shows forecast confidence", _ml["confidence"] in _dash_html, _ml["confidence"])
    check("dashboard shows the complete-month cutoff",
          _ml["data_cutoff_label"] in _dash_html, _ml["data_cutoff_label"])
    check("dashboard shows the baseline comparison",
          _ml["baseline"] in _dash_html
          and f"{_ml['skill_score']:.2f}" in _dash_html,
          f"{_ml['baseline']} / skill {_ml['skill_score']}")
    check("dashboard carries the offline/privacy disclaimer",
          "nothing leaves this computer" in _dash_html)
else:
    check("dashboard renders the ML fallback reason",
          "Machine-learning forecast unavailable" in _dash_html, _ml.get("reason", ""))

_analytics_html = captain.get("/analytics").data.decode("utf-8", "ignore")
check("analytics renders the AI threat forecast card", "AI threat forecast" in _analytics_html)
if _ml.get("available"):
    check("analytics lists every purok's prediction",
          all(z["zone"] in _analytics_html for z in _ml["zones"]))
    check("analytics reports the backtest error",
          f"{_ml['mae_count']}" in _analytics_html, f"MAE {_ml['mae_count']}")
    check("analytics names the backtest folds",
          f"{_ml['folds']} fold" in _analytics_html, f"{_ml['folds']} folds")
    check("analytics reports the baseline skill",
          _ml["baseline"] in _analytics_html
          and f"{_ml['skill_score']:.2f}" in _analytics_html,
          f"{_ml['baseline']} / skill {_ml['skill_score']}")
    check("analytics shows the training cutoff",
          _ml["data_cutoff"] in _analytics_html, _ml["data_cutoff"])
    check("analytics shows empirical prediction ranges",
          all(f"{z['count_low']}–{z['count_high']}" in _analytics_html
              for z in _ml["zones"]),
          "80% range column")

# The module must degrade gracefully rather than raise.
_original_ml = forecasting.ML_AVAILABLE
try:
    forecasting.ML_AVAILABLE = False
    _fallback = forecasting.build_forecast([], tsapp.ZONES)
    check("missing ML libraries return an unavailable stub",
          _fallback.get("available") is False and bool(_fallback.get("reason")),
          str(_fallback)[:140])
finally:
    forecasting.ML_AVAILABLE = _original_ml

_short = forecasting.build_forecast([], tsapp.ZONES)
check("empty history returns an unavailable stub",
      _short.get("available") is False and bool(_short.get("reason")),
      str(_short)[:140])

for label, path in [
    ("GET /incidents/view/<token>", f"/incidents/view/{inc_token}"),
    ("GET /incidents/edit/<token>", f"/incidents/edit/{inc_token}"),
    ("GET /users/edit/<token>", f"/users/edit/{admin_token}"),
    ("GET /residents/view/<token>", f"/residents/view/{res_token}"),
    ("GET /residents/edit/<token>", f"/residents/edit/{res_token}"),
]:
    ok_response(captain.get(path), 200, label, require_html=True)

for label, path in [
    ("GET /incidents/view/invalid -> 404", "/incidents/view/not-a-token"),
    ("GET /incidents/edit/invalid -> 404", "/incidents/edit/not-a-token"),
    ("GET /users/edit/invalid -> 404", "/users/edit/not-a-token"),
    ("GET /residents/view/invalid -> 404", "/residents/view/not-a-token"),
    ("GET /residents/edit/invalid -> 404", "/residents/edit/not-a-token"),
]:
    ok_response(captain.get(path), 404, label)

# JSON shape checks
api = captain.get("/api/search?q=juan").get_json(silent=True) or {}
check("search API returns incidents+residents keys", "incidents" in api and "residents" in api, str(api)[:120])
check("search API returned a resident match", bool(api.get("residents")), str(api.get("residents"))[:120])
heads = captain.get("/api/residents/heads?q=").get_json(silent=True) or []
check("household-head lookup returns results", len(heads) > 0, f"{len(heads)} heads")
check("household-head payload exposes no raw id",
      all(set(h.keys()) == {"token", "code", "name", "purok", "age", "duplicate"} for h in heads),
      str(heads[0]) if heads else "")

# Exports + PDF
area("captain (admin) — exports and PDF")
resp = captain.get("/residents/export")
ok_response(resp, 200, "GET /residents/export")
check("resident export is CSV", "text/csv" in resp.headers.get("Content-Type", ""), resp.headers.get("Content-Type", ""))
check("resident export has Resident No. column", "Resident No." in resp.data.decode("utf-8", "ignore")[:200])

resp = captain.get("/incidents/export")
ok_response(resp, 200, "GET /incidents/export")
check("incident export is CSV", "text/csv" in resp.headers.get("Content-Type", ""), resp.headers.get("Content-Type", ""))
check("incident export has Blotter No column", "Blotter No" in resp.data.decode("utf-8", "ignore")[:200])
check("incident export has age columns",
      "Complainant Age" in resp.data.decode("utf-8", "ignore")[:400]
      and "Respondent Age" in resp.data.decode("utf-8", "ignore")[:400])
check("incident export has respondent address column",
      "Respondent Address" in resp.data.decode("utf-8", "ignore")[:400])

resp = captain.get("/report/pdf")
ok_response(resp, 200, "GET /report/pdf (captain)")
check("PDF content type", resp.headers.get("Content-Type", "").startswith("application/pdf"),
      resp.headers.get("Content-Type", ""))
check("PDF magic bytes", resp.data[:5] == b"%PDF-", repr(resp.data[:8]))
check("PDF is non-trivial", len(resp.data) > 20_000, f"{len(resp.data):,} bytes")

# ── Secretary: allowed vs forbidden ─────────────────────────────────────────
area("secretary — role coverage")
for label, path in [
    ("GET /dashboard", "/dashboard"),
    ("GET /incidents", "/incidents"),
    ("GET /incidents/add", "/incidents/add"),
    ("GET /analytics", "/analytics"),
    ("GET /reports/monthly", "/reports/monthly"),
    ("GET /residents", "/residents"),
    ("GET /residents/add", "/residents/add"),
    ("GET /incidents/import", "/incidents/import"),
    ("GET /about", "/about"),
]:
    ok_response(secretary_client.get(path), 200, f"secretary {label}", require_html=True)

for label, path in [
    ("incident view", f"/incidents/view/{inc_token}"),
    ("incident edit", f"/incidents/edit/{inc_token}"),
    ("resident view", f"/residents/view/{res_token}"),
    ("resident edit", f"/residents/edit/{res_token}"),
]:
    ok_response(secretary_client.get(path), 200, f"secretary {label} allowed", require_html=True)

for label, path in [
    ("GET /users", "/users"),
    ("GET /users/add", "/users/add"),
    ("GET /audit", "/audit"),
    ("GET /users/edit/<token>", f"/users/edit/{secretary_token}"),
]:
    resp = secretary_client.get(path)
    good = redirects_to(resp, "/dashboard")
    record(good, f"secretary denied {label}",
           f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")

resp = secretary_client.post(
    "/users/add",
    data={"username": "smoke_forbidden_user", "password": "x" * 10,
          "role": "secretary", "full_name": "Forbidden", "confirm_password": "sec1234567"},
    follow_redirects=False,
)
record(redirects_to(resp, "/dashboard"), "secretary cannot POST /users/add",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    forbidden_created = User.query.filter_by(username="smoke_forbidden_user").first() is not None
check("forbidden user was not created", not forbidden_created)

resp = secretary_client.post(f"/users/deactivate/{admin_token}",
                             data={"confirm_password": "sec1234567"}, follow_redirects=False)
record(redirects_to(resp, "/dashboard"), "secretary cannot deactivate users",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")

resp = secretary_client.post(f"/residents/deactivate/{res_token}",
                             data={"confirm_password": "sec1234567"}, follow_redirects=False)
record(redirects_to(resp, "/dashboard"), "secretary cannot deactivate residents",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    still_active = db.session.get(Resident, sample_res.id).status == "Active"
check("resident was not deactivated by secretary", still_active)

# ── Write flows: incidents ──────────────────────────────────────────────────
area("write flows — incidents")
now_local = datetime.now().strftime("%Y-%m-%dT%H:%M")
new_inc_id, new_inc_token, new_inc_blotter = None, "", ""
with app.app_context():
    max_inc_id = db.session.query(db.func.max(Incident.id)).scalar() or 0
resp = secretary_client.post("/incidents/add", data={
    "incident_type": "Other",
    "incident_type_other": "Smoke Test Violation",
    "zone": "Purok 6",
    "incident_date": now_local,
    "complainant": "SMOKE QA COMPLAINANT",
    "complainant_age": "41",
    "complainant_address": "Smoke QA Address",
    "complainant_contact": "09000000000",
    "respondent": "SMOKE QA RESPONDENT",
    "respondent_age": "29",
    "respondent_address": "Smoke QA Respondent Address",
    "location": "Smoke QA Location",
    "responder": "SMOKE-01",
    "severity": "High",
    "description": "Smoke test incident created by automated verification.",
}, follow_redirects=False)
check("secretary can file an incident", redirects_to(resp, "/incidents"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")

with app.app_context():
    # Encrypted columns use a random IV, so an SQL filter on plaintext can
    # never match. Look the row up by its unencrypted primary key instead.
    new_inc = Incident.query.filter(Incident.id > max_inc_id).order_by(Incident.id.desc()).first()
    check("new incident persisted", new_inc is not None)
    if new_inc:
        check("new incident has expected complainant", new_inc.complainant == "SMOKE QA COMPLAINANT",
              (new_inc.complainant or "")[:40])
        check("complainant age persisted", new_inc.complainant_age == 41, str(new_inc.complainant_age))
        check("respondent age persisted", new_inc.respondent_age == 29, str(new_inc.respondent_age))
        check("respondent address persisted",
              new_inc.respondent_address == "Smoke QA Respondent Address",
              (new_inc.respondent_address or "")[:40])
        check("incident type uses free-text 'Other' value", new_inc.incident_type == "Smoke Test Violation",
              new_inc.incident_type)
        check("blotter number assigned", bool(re.fullmatch(r"BLT-\d{4}-\d{4,}", new_inc.blotter_no or "")),
              new_inc.blotter_no or "")
        check("incident date parsed", new_inc.incident_date is not None)
        check("new incident status is Open", new_inc.status == "Open", new_inc.status)
        new_inc_id = new_inc.id
        new_inc_token = tsapp.enc_id(new_inc.id)
        new_inc_blotter = new_inc.blotter_no

resp = secretary_client.get(f"/incidents/view/{new_inc_token}")
_view_html = resp.data.decode("utf-8", "ignore")
check("incident view shows both ages",
      resp.status_code == 200 and "41 yrs old" in _view_html and "29 yrs old" in _view_html,
      f"HTTP {resp.status_code}")
check("incident view shows respondent address",
      "Smoke QA Respondent Address" in _view_html, f"HTTP {resp.status_code}")

# Server-side edge cases the browser validation would otherwise hide.
resp = secretary_client.post("/incidents/add", data={
    "incident_type": "Other", "incident_type_other": "",
    "zone": "Purok 1", "severity": "Low",
}, follow_redirects=False)
check("blank 'Other' incident type is rejected",
      resp.status_code == 400 and b"Please specify the incident type" in resp.data,
      f"HTTP {resp.status_code}")
resp = secretary_client.post("/incidents/add", data={
    "incident_type": "Theft", "complainant_contact": "call me maybe",
    "zone": "Purok 1", "severity": "Low",
}, follow_redirects=False)
check("alphabetic complainant contact is rejected",
      resp.status_code == 400 and b"digits only" in resp.data,
      f"HTTP {resp.status_code}")

# Verify at-rest encryption of the new record
if new_inc_id is None:
    record(False, "cannot verify new incident encryption", "new incident was not persisted")
else:
    with sqlite3.connect(str(COPY_DB)) as con:
        row = con.execute("select complainant, description from incident where id=?", (new_inc_id,)).fetchone()
    plain_in_db = "SMOKE QA COMPLAINANT" in (row[0] or "") or "Smoke test incident" in (row[1] or "")
    check("incident PII is encrypted at rest", row and not plain_in_db
          and (row[0] or "").startswith("gAAAA"), (row[0] or "")[:24])

resp = secretary_client.get("/incidents?q=smoke")
check("incident list search finds the new record", resp.status_code == 200 and new_inc_blotter in resp.data.decode("utf-8", "ignore"),
      new_inc_blotter)
resp = secretary_client.get("/api/search?q=smoke")
found = any(i.get("blotter") == new_inc_blotter for i in (resp.get_json(silent=True) or {}).get("incidents", []))
check("global search API finds the new record", found, new_inc_blotter)

resp = secretary_client.post(f"/incidents/edit/{new_inc_token}", data={
    "incident_type": "Smoke Test Violation",
    "zone": "Purok 6",
    "incident_date": "2025-03-04T09:15",
    "complainant": "SMOKE QA COMPLAINANT",
    "complainant_age": "42",
    "complainant_address": "Smoke QA Address",
    "complainant_contact": "09000000000",
    "respondent": "SMOKE QA RESPONDENT",
    "respondent_age": "30",
    "respondent_address": "Smoke QA Respondent Address Updated",
    "location": "Smoke QA Location",
    "responder": "SMOKE-01",
    "severity": "Medium",
    "status": "Resolved",
    "description": "Smoke test incident resolved by automated verification.",
}, follow_redirects=False)
check("secretary can edit an incident", redirects_to(resp, "/incidents"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    edited = db.session.get(Incident, new_inc_id)
    check("incident status updated to Resolved", edited.status == "Resolved", edited.status)
    check("resolved_at stamped on resolution", edited.resolved_at is not None)
    check("edited complainant age persisted", edited.complainant_age == 42, str(edited.complainant_age))
    check("edited respondent age persisted", edited.respondent_age == 30, str(edited.respondent_age))
    check("edited respondent address persisted",
          edited.respondent_address == "Smoke QA Respondent Address Updated",
          (edited.respondent_address or "")[:40])
    check("edited incident_date is persisted",
          edited.incident_date == datetime(2025, 3, 4, 9, 15),
          str(edited.incident_date))

# Reopening a case must clear resolved_at again.
resp = secretary_client.post(f"/incidents/edit/{new_inc_token}", data={
    "incident_type": "Smoke Test Violation",
    "zone": "Purok 6",
    "incident_date": "2025-03-04T09:15",
    "complainant": "SMOKE QA COMPLAINANT",
    "respondent": "SMOKE QA RESPONDENT",
    "location": "Smoke QA Location",
    "severity": "Medium",
    "status": "Ongoing",
    "description": "Reopened by smoke test.",
}, follow_redirects=False)
with app.app_context():
    reopened = db.session.get(Incident, new_inc_id)
    check("reopening an incident clears resolved_at", reopened.resolved_at is None,
          str(reopened.resolved_at))

# CSV import
area("write flows — CSV import")
_csv = io.StringIO()
_w = csv.writer(_csv)
_w.writerow([
    "Blotter No", "Incident Type", "Complainant", "Complainant Age",
    "Complainant Address", "Complainant Contact", "Respondent", "Respondent Age",
    "Respondent Address", "Location", "Purok", "Severity", "Status", "Responder", "Description",
    "Date Filed", "Date Resolved",
])
_w.writerow([
    "BLT-SMOKE-0001", "Smoke CSV Import", "Smoke CSV Person", "55",
    "Smoke Addr", "09111111111", "Smoke CSV Resp", "44",
    "Smoke CSV Resp Addr", "Smoke Loc", "Purok 6", "Low", "Open", "SMOKE-02",
    "Imported by smoke test", "2026-01-02 10:30", "",
])
_w.writerow([new_inc_blotter, "Smoke Duplicate", *[""] * 15])
_w.writerow([])
csv_body = _csv.getvalue()
resp = secretary_client.post(
    "/incidents/import",
    data={"csv_file": (io.BytesIO(csv_body.encode("utf-8")), "smoke_import.csv")},
    content_type="multipart/form-data",
    follow_redirects=False,
)
check("CSV import accepted", redirects_to(resp, "/incidents"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    imported = Incident.query.filter_by(blotter_no="BLT-SMOKE-0001").first()
    check("CSV row imported", imported is not None)
    check("imported row keeps its blotter number", imported and imported.blotter_no == "BLT-SMOKE-0001")
    check("CSV import preserves Date Filed as incident_date",
          imported is not None and imported.incident_date == datetime(2026, 1, 2, 10, 30),
          str(imported.incident_date) if imported else "")
    check("CSV import stores created_at in UTC (Date Filed 10:30 PHT -> 02:30 UTC)",
          imported is not None and imported.created_at == datetime(2026, 1, 2, 2, 30),
          str(imported.created_at) if imported else "")
    check("CSV import preserves complainant age",
          imported is not None and imported.complainant_age == 55,
          str(imported.complainant_age) if imported else "")
    check("CSV import preserves respondent age",
          imported is not None and imported.respondent_age == 44,
          str(imported.respondent_age) if imported else "")
    check("CSV import preserves respondent address",
          imported is not None and imported.respondent_address == "Smoke CSV Resp Addr",
          (imported.respondent_address or "")[:40] if imported else "")

resp = secretary_client.post(
    "/incidents/import",
    data={"csv_file": (io.BytesIO(b"not a csv"), "nope.txt")},
    content_type="multipart/form-data",
    follow_redirects=False,
)
record(redirects_to(resp, "/incidents/import"), "non-CSV upload rejected",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")

# ── Write flows: residents and households ───────────────────────────────────
area("write flows — residents and households")
with app.app_context():
    max_res_id = db.session.query(db.func.max(Resident.id)).scalar() or 0
resp = secretary_client.post("/residents/add", data={
    "full_name": "SMOKE QA HEAD",
    "birthday": "1980-05-04",
    "gender": "Female",
    "civil_status": "Married",
    "contact": "09222222222",
    "address": "Smoke QA House",
    "purok": "Purok 6",
    "is_household_head": "yes",
}, follow_redirects=False)
check("secretary can register a household head", redirects_to(resp, "/residents"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    head = Resident.query.filter(Resident.id > max_res_id).order_by(Resident.id.desc()).first()
    check("new head persisted", head is not None)
    check("new head has expected name", head and head.full_name == "SMOKE QA HEAD",
          (head.full_name if head else "") or "")
    check("head is flagged as household head", head and head.is_household_head)
    check("resident code generated", bool(re.fullmatch(r"RES-\d{5}", head.code or "")) if head else False,
          head.code if head else "")
    head_id = head.id if head else 0
    head_token = tsapp.enc_id(head.id) if head else ""

resp = secretary_client.post("/residents/add", data={
    "full_name": "SMOKE QA MEMBER",
    "birthday": "2010-01-01",
    "gender": "Male",
    "civil_status": "Single",
    "contact": "09333333333",
    "address": "Smoke QA House",
    "purok": "Purok 6",
    "is_household_head": "no",
    "household_head_id": head_token,
}, follow_redirects=False)
check("secretary can register a household member", redirects_to(resp, "/residents"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    member = Resident.query.filter(Resident.id > max_res_id,
                                   Resident.id != head_id).order_by(Resident.id.desc()).first()
    check("member is linked to head", member and member.household_head_id == head_id,
          str(member.household_head_id) if member else "")
    check("member has expected name", member and member.full_name == "SMOKE QA MEMBER",
          (member.full_name if member else "") or "")
    member_id = member.id if member else 0
    member_token = tsapp.enc_id(member.id) if member else ""

resp = secretary_client.get(f"/api/residents/heads?q=SMOKE")
heads_payload = resp.get_json(silent=True) or []
check("head picker finds the new head", any(h.get("name") == "SMOKE QA HEAD" for h in heads_payload),
      f"{len(heads_payload)} result(s)")
# exclude= must hide the resident being edited
resp = secretary_client.get(f"/api/residents/heads?q=SMOKE&exclude={head_token}")
excluded = resp.get_json(silent=True) or []
check("head picker honours exclude token", not any(h.get("name") == "SMOKE QA HEAD" for h in excluded))

# Invalid head token -> 400, no write
resp = secretary_client.post("/residents/add", data={
    "full_name": "SMOKE QA BAD TOKEN",
    "purok": "Purok 6",
    "is_household_head": "no",
    "household_head_id": "tampered-token",
}, follow_redirects=False)
check("tampered household-head token rejected with 400", resp.status_code == 400, f"HTTP {resp.status_code}")

# Invalid birthday and contact must be rejected, not silently discarded.
resp = secretary_client.post("/residents/add", data={
    "full_name": "SMOKE QA BAD BIRTHDAY",
    "birthday": "not-a-date",
    "purok": "Purok 6",
    "is_household_head": "yes",
}, follow_redirects=False)
check("invalid birthday is rejected with 400",
      resp.status_code == 400 and b"valid date" in resp.data, f"HTTP {resp.status_code}")
resp = secretary_client.post("/residents/add", data={
    "full_name": "SMOKE QA BAD CONTACT",
    "contact": "call-me-maybe",
    "purok": "Purok 6",
    "is_household_head": "yes",
}, follow_redirects=False)
check("alphabetic resident contact is rejected with 400",
      resp.status_code == 400 and b"digits only" in resp.data, f"HTTP {resp.status_code}")
with app.app_context():
    bad = Resident.query.filter(Resident.id > max_res_id).all()
    check("tampered-token resident not created",
          not any(r.full_name == "SMOKE QA BAD TOKEN" for r in bad))

# Demoting a head with members -> 400
resp = secretary_client.post(f"/residents/edit/{head_token}", data={
    "full_name": "SMOKE QA HEAD",
    "birthday": "1980-05-04",
    "gender": "Female",
    "civil_status": "Married",
    "contact": "09222222222",
    "address": "Smoke QA House",
    "purok": "Purok 6",
    "is_household_head": "no",
}, follow_redirects=False)
check("cannot demote head who still has members", resp.status_code == 400, f"HTTP {resp.status_code}")

# Circular household: member assigned as its own head's head -> 400
resp = secretary_client.post(f"/residents/edit/{head_token}", data={
    "full_name": "SMOKE QA HEAD",
    "birthday": "1980-05-04",
    "gender": "Female",
    "civil_status": "Married",
    "contact": "09222222222",
    "address": "Smoke QA House",
    "purok": "Purok 6",
    "is_household_head": "no",
    "household_head_id": member_token,
}, follow_redirects=False)
check("circular household / demotion blocked", resp.status_code == 400, f"HTTP {resp.status_code}")

# Resident edit with valid data
resp = secretary_client.post(f"/residents/edit/{member_token}", data={
    "full_name": "SMOKE QA MEMBER",
    "birthday": "2010-01-01",
    "gender": "Male",
    "civil_status": "Single",
    "contact": "09333333333",
    "address": "Smoke QA House Updated",
    "purok": "Purok 6",
    "is_household_head": "no",
    "household_head_id": head_token,
}, follow_redirects=False)
check("secretary can edit a resident", redirects_to_resident(resp, member_id),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")

# Resident PII at rest
with sqlite3.connect(str(COPY_DB)) as con:
    raw = con.execute("select full_name, contact, address from resident where id=?", (head_id,)).fetchone()
check("resident PII is encrypted at rest",
      raw is not None and "SMOKE QA HEAD" not in (raw[0] or "") and (raw[0] or "").startswith("gAAAA"),
      (raw[0] or "")[:24] if raw else "")

# Household code search
resp = secretary_client.get("/residents?q=SMOKE")
ok_response(resp, 200, "resident search by name")

# ── Write flows: user management (captain only) ─────────────────────────────
area("write flows — user management (captain)")
resp = captain.post("/users/add", data={
    "username": "smoke_user", "full_name": "Smoke User",
    "role": "secretary", "password": "smokepass123",
    "confirm_password": "wrong-captain-password",
}, follow_redirects=False)
check("add user with wrong captain password stays on form", resp.status_code == 200, f"HTTP {resp.status_code}")
with app.app_context():
    check("user not created when password gate fails", User.query.filter_by(username="smoke_user").first() is None)

resp = captain.post("/users/add", data={
    "username": "smoke_user", "full_name": "Smoke User",
    "role": "secretary", "password": "smokepass123",
    "confirm_password": "admin12345",
}, follow_redirects=False)
check("add user with correct captain password succeeds", redirects_to(resp, "/users"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    smoke_user = User.query.filter_by(username="smoke_user").first()
    check("new user persisted", smoke_user is not None)
    check("new user hashed password", smoke_user and smoke_user.password.startswith(("scrypt:", "pbkdf2:")),
          smoke_user.password[:20] if smoke_user else "")
    smoke_user_id = smoke_user.id if smoke_user else 0
    smoke_user_token = tsapp.enc_id(smoke_user.id) if smoke_user else ""

resp = captain.post("/users/add", data={
    "username": "smoke_user", "full_name": "Duplicate",
    "role": "secretary", "password": "smokepass123", "confirm_password": "admin12345",
}, follow_redirects=False)
check("duplicate username rejected", resp.status_code == 200, f"HTTP {resp.status_code}")

resp = captain.post(f"/users/edit/{smoke_user_token}", data={
    "username": "smoke_user", "full_name": "Smoke User Renamed",
    "role": "secretary", "new_password": "newsmokepass", "confirm_password": "admin12345",
}, follow_redirects=False)
check("edit user succeeds", redirects_to(resp, "/users"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    check("edited full name persisted", db.session.get(User, smoke_user_id).full_name == "Smoke User Renamed")

resp = captain.post(f"/users/edit/{smoke_user_token}", data={
    "username": "smoke_user", "full_name": "Smoke User Renamed",
    "role": "secretary", "new_password": "123", "confirm_password": "admin12345",
}, follow_redirects=False)
check("short new password rejected", resp.status_code == 200, f"HTTP {resp.status_code}")

# New account can log in
smoke_client = enable_csrf(app.test_client())
resp = login(smoke_client, "smoke_user", "newsmokepass")
check("newly created account can log in", redirects_to(resp, "/dashboard"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")

# Self-deactivation blocked
resp = captain.post(f"/users/deactivate/{admin_token}", data={"confirm_password": "admin12345"},
                    follow_redirects=False)
record(redirects_to(resp, "/users"), "captain cannot deactivate own account",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    check("admin account still active after self-deactivation attempt",
          db.session.get(User, admin.id).is_active is True)

# Deactivation with wrong password
resp = captain.post(f"/users/deactivate/{smoke_user_token}",
                    data={"confirm_password": "wrong"}, follow_redirects=False)
record(redirects_to(resp, "/users"), "deactivate with wrong password returns to users",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    check("user still active after wrong password", db.session.get(User, smoke_user_id).is_active is True)

resp = captain.post(f"/users/deactivate/{smoke_user_token}",
                    data={"confirm_password": "admin12345"}, follow_redirects=False)
record(redirects_to(resp, "/users"), "deactivate user with correct password",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    check("user deactivated", db.session.get(User, smoke_user_id).is_active is False)

resp = login(enable_csrf(app.test_client()), "smoke_user", "newsmokepass")
check("deactivated account cannot log in", resp.status_code == 200 and not redirects_to(resp, "/dashboard"),
      f"HTTP {resp.status_code}")

# An account that was already signed in before deactivation should lose access.
resp = smoke_client.get("/dashboard", follow_redirects=False)
check("deactivated user's existing session is rejected", redirects_to(resp, "/"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")

# Resident deactivation (captain only)
area("write flows — resident deactivation (captain)")
resp = captain.post(f"/residents/deactivate/{head_token}", data={"confirm_password": "wrong"},
                    follow_redirects=False)
record(redirects_to_resident(resp, head_id),
       "resident deactivation with wrong password refused",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    check("resident still active after wrong password", db.session.get(Resident, head_id).status == "Active")

resp = captain.post(f"/residents/deactivate/{head_token}", data={"confirm_password": "admin12345"},
                    follow_redirects=False)
record(redirects_to_resident(resp, head_id),
       "household head with members cannot be deactivated",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    check("head still active while members remain",
          db.session.get(Resident, head_id).status == "Active")

resp = captain.post(f"/residents/deactivate/{member_token}", data={"confirm_password": "admin12345"},
                    follow_redirects=False)
record(redirects_to(resp, "/residents"), "household member deactivation succeeds",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    check("member marked Inactive", db.session.get(Resident, member_id).status == "Inactive")

resp = captain.post(f"/residents/deactivate/{head_token}", data={"confirm_password": "admin12345"},
                    follow_redirects=False)
record(redirects_to(resp, "/residents"), "resident deactivation succeeds once members are inactive",
       f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")
with app.app_context():
    check("resident marked Inactive", db.session.get(Resident, head_id).status == "Inactive")

# ── Audit trail ─────────────────────────────────────────────────────────────
area("audit trail")
with app.app_context():
    recent_actions = [a.action for a in AuditLog.query.order_by(AuditLog.id.desc()).limit(40).all()]
for action in ("LOGIN", "ADD_INCIDENT", "EDIT_INCIDENT", "ADD_RESIDENT", "EDIT_RESIDENT",
               "ADD_USER", "EDIT_USER", "DEACTIVATE_USER", "DEACTIVATE_RESIDENT",
               "IMPORT_INCIDENTS", "EXPORT_RESIDENTS", "EXPORT_INCIDENTS", "GENERATE_PDF"):
    check(f"audit trail recorded {action}", action in recent_actions)
resp = captain.get("/audit")
check("audit page renders times in PHT label", resp.status_code == 200 and "GMT+8" in resp.data.decode("utf-8", "ignore"))

# ── Server-side robustness checks ──────────────────────────────────────────
area("robustness")
resp = captain.post("/incidents/add", data={"incident_type": "", "incident_date": ""},
                    follow_redirects=False)
check("empty incident type is rejected", resp.status_code == 400, f"HTTP {resp.status_code}")

resp = captain.post("/incidents/add", data={
    "incident_type": "Theft", "severity": "Apocalyptic", "zone": "Purok 6",
}, follow_redirects=False)
check("invalid severity is rejected", resp.status_code == 400, f"HTTP {resp.status_code}")

resp = captain.post("/incidents/add", data={
    "incident_type": "Theft", "severity": "Low", "zone": "Purok 99",
}, follow_redirects=False)
check("invalid purok is rejected", resp.status_code == 400, f"HTTP {resp.status_code}")

resp = captain.post("/incidents/add", data={
    "incident_type": "Theft", "severity": "Low", "zone": "Purok 6",
    "complainant_age": "not-a-number",
}, follow_redirects=False)
check("non-numeric age is rejected", resp.status_code == 400, f"HTTP {resp.status_code}")

resp = captain.post("/incidents/add", data={
    "incident_type": "Theft", "severity": "Low", "zone": "Purok 6",
    "respondent_age": "140",
}, follow_redirects=False)
check("out-of-range age is rejected", resp.status_code == 400, f"HTTP {resp.status_code}")


resp = captain.post("/residents/add", data={
    "full_name": "   ", "purok": "Purok 6", "is_household_head": "no",
}, follow_redirects=False)
check("blank resident name is rejected", resp.status_code == 400, f"HTTP {resp.status_code}")

resp = captain.get("/reports/monthly?year=abc&month=99")
ok_response(resp, 200, "monthly report tolerates bad year/month")

resp = captain.get("/incidents?page=-5")
ok_response(resp, 200, "incident list tolerates negative page")

resp = captain.get("/api/search?q=")
ok_response(resp, 200, "search API tolerates empty query")

resp = captain.get("/report/pdf", headers={"Accept": "text/html"})
ok_response(resp, 200, "PDF endpoint ignores Accept header")

# ── Extra checks that surface known code-level risks ───────────────────────
area("code-level risk checks")
# 1. Role value is not validated server-side.
resp = captain.post("/users/add", data={
    "username": "smoke_role_probe", "full_name": "Role Probe",
    "role": "superadmin", "password": "probepass123", "confirm_password": "admin12345",
}, follow_redirects=False)
with app.app_context():
    probe = User.query.filter_by(username="smoke_role_probe").first()
    if probe:
        warn("add-user accepts arbitrary role values", f"created role={probe.role!r}; server should whitelist captain/secretary")
    else:
        record(True, "add-user rejects non-whitelisted role")

# 2. Password policy on account creation.
resp = captain.post("/users/add", data={
    "username": "smoke_weak_pw", "full_name": "Weak Password",
    "role": "secretary", "password": "1", "confirm_password": "admin12345",
}, follow_redirects=False)
with app.app_context():
    weak = User.query.filter_by(username="smoke_weak_pw").first()
    if weak:
        warn("add-user accepts a 1-character password", "no minimum length enforced on creation")
    else:
        record(True, "add-user enforces a minimum password length")

# 3. CSRF token presence and enforcement.
form_html = captain.get("/incidents/add").data.decode("utf-8", "ignore")
check("POST forms include a CSRF token", 'name="csrf_token"' in form_html)
raw = app.test_client()
resp = raw.post("/", data={"username": "admin", "password": "admin12345"},
                follow_redirects=False)
check("POST without a CSRF token is rejected",
      resp.status_code in (301, 302, 303) and not redirects_to(resp, "/dashboard"),
      f"HTTP {resp.status_code} -> {resp.headers.get('Location')}")

# 4. Resident export ordering: verify the actual CSV, not the SQL order.
resp = captain.get("/residents/export")
exported_rows = list(csv.DictReader(io.StringIO(resp.data.decode("utf-8", "ignore"))))
# csv_cell() prefixes formula-leading names with an apostrophe; strip it before
# checking alphabetical order so the CSV-injection guard does not fail the test.
exported_names = [r.get("Full Name", "").lstrip("'") for r in exported_rows]
check("resident CSV export is alphabetically sorted",
      exported_names == sorted(exported_names, key=str.casefold),
      f"{len(exported_names)} rows")

# 5. Client-side escaping helper is used for API-derived HTML.
appjs = (BASE_DIR / "static" / "app.js").read_text(encoding="utf-8", errors="ignore")
check("command palette escapes API data",
      "const esc" in appjs and "esc(r.name)" in appjs,
      "esc() helper must wrap resident names inserted via innerHTML")

# 6. open_browser.py honours THREASENSE_PORT.
ob = (BASE_DIR / "open_browser.py").read_text(encoding="utf-8", errors="ignore")
check("open_browser.py honours THREASENSE_PORT", "THREASENSE_PORT" in ob)

# 7. Production entry point initialises the database.
check("wsgi.py exists", (BASE_DIR / "wsgi.py").exists())
check("Procfile uses the initialising WSGI entry point",
      "wsgi:app" in (BASE_DIR / "Procfile").read_text(encoding="utf-8", errors="ignore"))

# ── Database integrity / WAL ────────────────────────────────────────────────
area("database integrity")
with sqlite3.connect(str(COPY_DB)) as con:
    integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
    journal = con.execute("PRAGMA journal_mode").fetchone()[0]
    fk = con.execute("PRAGMA foreign_keys").fetchone()[0]
check("database integrity_check ok", integrity == "ok", integrity)
check("database uses WAL journal mode", str(journal).lower() == "wal", str(journal))

with app.app_context():
    check("incident count grew as expected", Incident.query.count() >= incident_count_before + 2,
          f"{incident_count_before} -> {Incident.query.count()}")
    check("resident count grew as expected", Resident.query.count() >= resident_count_before + 2,
          f"{resident_count_before} -> {Resident.query.count()}")
    check("user count grew as expected", User.query.count() == user_count_before + 1,
          f"{user_count_before} -> {User.query.count()}")

# ── Summary ─────────────────────────────────────────────────────────────────
passed = [r for r in RESULTS if r["status"] == "PASS"]
warned = [r for r in RESULTS if r["status"] == "WARN"]
failed = [r for r in RESULTS if r["status"] == "FAIL"]

print("\n" + "=" * 72)
print(f" RESULT: {len(passed)} passed, {len(warned)} warning(s), {len(failed)} failed")
print("=" * 72)

if warned:
    print("\nWARNINGS (non-fatal, worth fixing):")
    for r in warned:
        print(f"  ! [{r['area']}] {r['name']} — {r['detail']}")

if failed:
    print("\nFAILURES:")
    for r in failed:
        print(f"  x [{r['area']}] {r['name']} — {r['detail']}")
else:
    print("\nNo failures: all route, auth, role, CRUD, export, and PDF checks passed.")

print(f"\nTemp database kept for inspection: {TMP_DIR}")
print("(Delete it when you are done looking at it.)")

sys.exit(1 if failed else 0)
