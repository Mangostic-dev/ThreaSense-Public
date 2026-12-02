from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash, make_response, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta, timezone, date
from functools import wraps
from collections import Counter, deque
from math import ceil
from pathlib import Path
from urllib.parse import urlparse
import os, io, sqlite3, secrets, threading, time


def utcnow():
    """Naive UTC 'now' for the DateTime columns in this schema.

    The database stores naive UTC. Converting to UTC first and then dropping
    tzinfo keeps existing rows comparable while avoiding the deprecated
    ``utcnow()`` API.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def phtnow():
    """Naive Philippine wall-clock 'now' for ``incident_date`` values.

    ``incident_date`` is a PHT wall-clock field, unlike the UTC audit and
    ``created_at`` columns. Using UTC here would shift an undated incident by
    eight hours and could move it into the previous month around midnight.
    """
    return datetime.now(timezone(timedelta(hours=8))).replace(tzinfo=None)


from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether, Image, PageBreak
from reportlab.graphics.shapes import Drawing, Circle, Rect, String, Line
from reportlab.graphics import renderPDF

from cryptography.fernet import Fernet
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.types import TypeDecorator, Text

from threasecrets import load_secrets
from forecasting import build_forecast

basedir = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = Path(os.environ.get("THREASENSE_INSTANCE_DIR") or (Path(basedir) / "instance")).resolve()
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.environ.get("THREASENSE_DB_PATH") or (INSTANCE_DIR / "threaSense.db"))

# Secrets come from the OS environment or a locked-down secrets file.
# Generated on first run; never hardcoded here.
_SECRETS = load_secrets(INSTANCE_DIR)

app = Flask(__name__)
app.secret_key = _SECRETS["SECRET_KEY"]
app.config.update(
    SQLALCHEMY_DATABASE_URI=f"sqlite:///{DB_PATH.as_posix()}",
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SQLALCHEMY_ENGINE_OPTIONS={"connect_args": {"timeout": 15}},
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("THREASENSE_HTTPS") == "1",
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
    # An idle browser loses access after 30 minutes by default. Change with
    # THREASENSE_SESSION_MINUTES. The cookie is refreshed on each request.
    PERMANENT_SESSION_LIFETIME=timedelta(
        minutes=max(5, int(os.environ.get("THREASENSE_SESSION_MINUTES", "30")))),
)
db = SQLAlchemy(app)

# Behind a reverse proxy or tunnel (Cloudflare Tunnel, Tailscale Funnel, nginx),
# the proxy terminates TLS and connects from 127.0.0.1. Without this, every
# request appears to come from the proxy: the per-IP login throttle collapses
# into a single shared bucket and `request.is_secure` stays false. Opt-in only,
# because trusting forwarded headers on a directly reachable LAN port would let
# a client spoof its own address. Pair it with THREASENSE_HOST=127.0.0.1.
if os.environ.get("THREASENSE_BEHIND_PROXY") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Password policy. Ten characters is the floor; use 12+ for Captain accounts.
MIN_PASSWORD_LENGTH = max(8, int(os.environ.get("THREASENSE_MIN_PASSWORD_LENGTH", "10")))

# Login throttling (per IP + username, and a wider per-IP guard). State is
# in-process, which is correct for the single waitress process this app targets.
LOGIN_MAX_FAILS = max(1, int(os.environ.get("THREASENSE_LOGIN_MAX_FAILS", "5")))
LOGIN_MAX_IP_FAILS = max(LOGIN_MAX_FAILS, int(os.environ.get("THREASENSE_LOGIN_MAX_IP_FAILS", "20")))
LOGIN_WINDOW_SECONDS = max(60, int(os.environ.get("THREASENSE_LOGIN_WINDOW", "900")))
_LOGIN_FAILS = {}
_LOGIN_LOCK = threading.Lock()


@event.listens_for(Engine, "connect")
def _sqlite_pragmas(dbapi_connection, _connection_record):
    """WAL + busy timeout so concurrent staff writes queue instead of erroring."""
    if not isinstance(dbapi_connection, sqlite3.Connection):
        return
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=FULL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA busy_timeout=10000")
    cursor.close()


@app.after_request
def _security_headers(response):
    """Baseline hardening headers (safe for the existing inline UI)."""
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'same-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    # The UI uses small inline scripts and style blocks, so 'unsafe-inline' is
    # required. Everything else is locked to this origin: no third-party code,
    # no outside form posts, no embedding by another site.
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'self'; object-src 'none'; "
        "img-src 'self' data:; font-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'")
    response.headers.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
    response.headers.setdefault('Cross-Origin-Resource-Policy', 'same-origin')
    if request.endpoint != 'static':
        # Personal data must not remain in the browser cache after logout or
        # after the session expires (back-button / shared-PC risk).
        response.headers.setdefault('Cache-Control', 'no-store, private')
        response.headers.setdefault('Pragma', 'no-cache')
    if os.environ.get("THREASENSE_HTTPS") == "1" or request.is_secure:
        response.headers.setdefault(
            'Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    return response


def csrf_token():
    """Return (and lazily create) the CSRF token tied to this session."""
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


app.jinja_env.globals['csrf_token'] = csrf_token


@app.before_request
def _csrf_protect():
    """Reject state-changing requests that do not carry the session token."""
    if request.endpoint == 'static':
        return
    # Make sure a token exists before templates render a form.
    csrf_token()
    if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
        return
    sent = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token', '')
    expected = session.get('_csrf_token', '')
    if sent and expected and secrets.compare_digest(sent, expected):
        return
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
        return jsonify({'ok': False,
                        'error': 'Your session expired. Refresh the page and try again.'}), 400
    flash('Security check failed. Refresh the page and try again.', 'danger')
    return redirect(_same_origin_referrer() or url_for('login'))


def _same_origin_referrer():
    """Return the Referer only when it points back at this application.

    Using request.referrer directly in a redirect turns a failed CSRF check
    into an open redirect (an attacker can set the Referer header).
    """
    ref = request.referrer
    if not ref:
        return None
    parsed = urlparse(ref)
    if parsed.scheme in ('http', 'https') and parsed.netloc == request.host:
        return ref
    return None


def _login_keys(username):
    ip = request.remote_addr or 'unknown'
    return (f'user:{ip}:{(username or "").strip().lower()}', f'ip:{ip}')


def _prune_login_failures(now):
    for key in list(_LOGIN_FAILS):
        attempts = _LOGIN_FAILS[key]
        while attempts and now - attempts[0] > LOGIN_WINDOW_SECONDS:
            attempts.popleft()
        if not attempts:
            del _LOGIN_FAILS[key]


def login_retry_after(username):
    """Return seconds until login is allowed again, or 0 when not throttled."""
    now = time.monotonic()
    with _LOGIN_LOCK:
        _prune_login_failures(now)
        for key, limit in zip(_login_keys(username), (LOGIN_MAX_FAILS, LOGIN_MAX_IP_FAILS)):
            attempts = _LOGIN_FAILS.get(key)
            if attempts and len(attempts) >= limit:
                return max(1, int(LOGIN_WINDOW_SECONDS - (now - attempts[0])))
    return 0


def record_login_failure(username):
    now = time.monotonic()
    with _LOGIN_LOCK:
        for key in _login_keys(username):
            _LOGIN_FAILS.setdefault(key, deque()).append(now)


def clear_login_failures(username):
    # Only the per-account bucket is cleared on success. The per-IP bucket is
    # left to age out so an attacker cannot reset the wider guard by logging
    # into their own valid account.
    user_key = _login_keys(username)[0]
    with _LOGIN_LOCK:
        _LOGIN_FAILS.pop(user_key, None)


def reset_login_limiter():
    """Test/support helper: clear all in-process throttle state."""
    with _LOGIN_LOCK:
        _LOGIN_FAILS.clear()


def password_policy_error(password):
    if len(password or '') < MIN_PASSWORD_LENGTH:
        return f'Password must be at least {MIN_PASSWORD_LENGTH} characters.'
    return None


def csv_cell(value):
    """Neutralise spreadsheet formula injection in exported CSV cells.

    Excel/LibreOffice execute cells beginning with = + - @ (and tab/CR). A
    leading apostrophe keeps the visible value but stores it as text.
    """
    if value is None:
        return ''
    text_value = str(value)
    if text_value and text_value[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + text_value
    return text_value


# --- Field-level encryption (at rest) ---
# ENCRYPTION_KEY lives in the secrets store (see threasecrets.py), never here.
_fernet_key = _SECRETS["ENCRYPTION_KEY"].encode("utf-8")
_fernet = Fernet(_fernet_key)



def enc_id(raw_id):
    """Turn a sequential DB integer ID into an opaque, non-guessable URL token."""
    try:
        return _fernet.encrypt(str(int(raw_id)).encode("utf-8")).decode("utf-8")
    except Exception:
        return ""

def dec_id(token):
    """Reverse enc_id(). Returns the integer ID, or None if the token is invalid."""
    try:
        return int(_fernet.decrypt(token.encode("utf-8")).decode("utf-8"))
    except Exception:
        return None

class EncryptedText(TypeDecorator):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None or value == "":
            return None
        if not isinstance(value, str):
            value = str(value)
        token = _fernet.encrypt(value.encode("utf-8"))
        return token.decode("utf-8")

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        try:
            plain = _fernet.decrypt(value.encode("utf-8"))
            return plain.decode("utf-8")
        except Exception:
            # If existing data was plaintext (older DB), keep it readable.
            return value

# ── MODELS ────────────────────────────────────────────────────────────────────

class User(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    username     = db.Column(db.String(80), unique=True, nullable=False)
    password     = db.Column(db.String(200), nullable=False)
    role         = db.Column(db.String(20), nullable=False)
    full_name    = db.Column(db.String(100))
    created_at   = db.Column(db.DateTime, default=utcnow)
    is_active    = db.Column(db.Boolean, default=True)
    # Incremented on password change / deactivation. Sessions carry the value
    # they authenticated with, so old cookies stop working immediately.
    auth_version = db.Column(db.Integer, nullable=False, default=0)

class Incident(db.Model):
    id             = db.Column(db.Integer, primary_key=True)
    blotter_no     = db.Column(db.String(20), unique=True)
    incident_type  = db.Column(db.String(100), nullable=False)
    description    = db.Column(EncryptedText)
    complainant    = db.Column(EncryptedText)
    complainant_age = db.Column(db.Integer)
    complainant_address = db.Column(EncryptedText)
    complainant_contact = db.Column(EncryptedText)
    respondent     = db.Column(EncryptedText)
    respondent_age = db.Column(db.Integer)
    respondent_address = db.Column(EncryptedText)
    location       = db.Column(EncryptedText)
    responder      = db.Column(EncryptedText)  # e.g., "Bravo 1-01"
    zone           = db.Column(db.String(20))
    incident_date  = db.Column(db.DateTime)
    status         = db.Column(db.String(20), default='Open')
    severity       = db.Column(db.String(20), default='Low')
    created_at     = db.Column(db.DateTime, default=utcnow)
    created_by     = db.Column(db.Integer, db.ForeignKey('user.id'))
    resolved_at    = db.Column(db.DateTime)

class AuditLog(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey('user.id'))
    username   = db.Column(db.String(80))
    action     = db.Column(db.String(200))
    module     = db.Column(db.String(50))
    ip_address = db.Column(db.String(50))
    timestamp  = db.Column(db.DateTime, default=utcnow)
    details    = db.Column(db.Text)

# ── HELPERS ───────────────────────────────────────────────────────────────────


class Resident(db.Model):
    id                = db.Column(db.Integer, primary_key=True)
    full_name         = db.Column(EncryptedText)
    birthday          = db.Column(db.Date)
    gender            = db.Column(db.String(20))
    civil_status      = db.Column(db.String(30))
    contact           = db.Column(EncryptedText)
    address           = db.Column(EncryptedText)
    purok             = db.Column(db.String(20))
    is_household_head = db.Column(db.Boolean, default=False)
    status            = db.Column(db.String(20), default='Active')
    created_at        = db.Column(db.DateTime, default=utcnow)
    created_by        = db.Column(db.Integer, db.ForeignKey('user.id'))
    household_head_id = db.Column(db.Integer, db.ForeignKey('resident.id'), nullable=True)

    @property
    def code(self):
        """Stable public identifier, e.g. RES-00042. Unique even for duplicate names."""
        return f"RES-{self.id:05d}" if self.id else "RES-—"

    @property
    def display_name(self):
        return self.full_name or "(unnamed resident)"


def resident_head_payload(r, duplicate_names=frozenset()):
    """JSON-safe summary used by the household-head picker."""
    key = (r.full_name or "").strip().lower()
    return {
        "token": enc_id(r.id),
        "code": r.code,
        "name": r.display_name,
        "purok": r.purok or "",
        "age": calc_age(r.birthday) if r.birthday else None,
        "duplicate": key in duplicate_names,
    }


def active_household_heads():
    return (Resident.query
            .filter_by(is_household_head=True, status='Active')
            .order_by(Resident.id)
            .all())


def _head_chain_contains(start_id, target_id):
    """True if following household_head_id from start_id reaches target_id."""
    seen = set()
    current = start_id
    while current and current not in seen:
        seen.add(current)
        parent = db.session.query(Resident.household_head_id).filter(Resident.id == current).scalar()
        if parent == target_id:
            return True
        current = parent
    return False


def resolve_household_head(raw_token, member=None):
    """Validate a submitted head token.

    Returns (head_or_None, error_message_or_None). The token is opaque and
    encrypted, so a tampered or guessed value is rejected before any DB write.
    """
    raw_token = (raw_token or "").strip()
    if not raw_token:
        return None, None
    head_id = dec_id(raw_token)
    if head_id is None:
        return None, "That household head selection is invalid. Please search again."
    head = db.session.get(Resident, head_id)
    if head is None:
        return None, "The selected household head no longer exists."
    if head.status != 'Active':
        return None, f"{head.code} ({head.display_name}) is inactive and cannot head a household."
    if not head.is_household_head:
        return None, f"{head.code} ({head.display_name}) is not marked as a household head."
    if member is not None:
        if head.id == member.id:
            return None, "A resident cannot be their own household head."
        if _head_chain_contains(head.id, member.id):
            return None, "That assignment would create a circular household."
    return head, None


def log_action(action, module, details=''):
    try:
        db.session.add(AuditLog(
            user_id=session.get('user_id'), username=session.get('username','system'),
            action=action, module=module, ip_address=request.remote_addr, details=details))
        db.session.commit()
    except Exception:
        # An audit-write failure must never take down the request, but it must
        # not be silent either: roll the failed row back and log it.
        db.session.rollback()
        app.logger.exception('Could not write audit log entry: %s / %s', module, action)

def active_captain_count(exclude_id=None):
    qry = User.query.filter_by(role='captain', is_active=True)
    if exclude_id is not None:
        qry = qry.filter(User.id != exclude_id)
    return qry.count()


def login_required(f):
    @wraps(f)
    def dec(*a, **kw):
        uid = session.get('user_id')
        if not uid:
            return redirect(url_for('login'))
        # Re-check the account on every request. Deactivating a user or
        # changing their role must take effect immediately, not only after
        # they happen to sign out.
        user = db.session.get(User, uid)
        if user is None or not user.is_active:
            session.clear()
            return redirect(url_for('login'))
        # Password changes bump auth_version, which invalidates every other
        # session that authenticated with the old password.
        if session.get('auth_version') != user.auth_version:
            session.clear()
            return redirect(url_for('login'))
        session['role'] = user.role
        session['username'] = user.username
        session['full_name'] = user.full_name
        return f(*a, **kw)
    return dec

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def dec(*a, **kw):
            if session.get('role') not in roles:
                flash('Access denied.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*a, **kw)
        return dec
    return decorator

def assign_blotter_no(inc):
    """Assign a unique, monotonic blotter number to a newly added incident.

    SQLite hands out the primary key first, so two staff filing at the same
    moment get different IDs (and therefore different blotter numbers). The old
    count()+1 scheme could return the same number twice and hit the UNIQUE
    constraint with a 500 error.
    """
    db.session.add(inc)
    db.session.flush()
    inc.blotter_no = f"BLT-{datetime.now().year}-{inc.id:04d}"
    return inc.blotter_no

def paginate_query(query, page, per_page=25, order_by=None):
    """Return (rows, total, page, pages) without loading the whole table."""
    if order_by is not None:
        query = query.order_by(order_by)
    total = query.order_by(None).count()
    pages = max(1, ceil(total / per_page))
    page = min(max(1, page), pages)
    rows = query.offset((page - 1) * per_page).limit(per_page).all()
    return rows, total, page, pages


def paginate_list(items, page, per_page=25):
    total = len(items)
    pages = max(1, ceil(total / per_page))
    page = min(max(1, page), pages)
    start = (page - 1) * per_page
    return items[start:start + per_page], total, page, pages


def get_analytics_data():
    from sqlalchemy import func

    def grouped(column):
        return dict(db.session.query(column, func.count(Incident.id)).group_by(column).all())

    # Incident timestamps are stored in UTC. Group by Philippine calendar
    # months so the monthly chart matches what the list and reports show.
    now_local = datetime.now(PH_TZ)
    monthly = []
    for m in range(1, 13):
        start, end = ph_month_bounds_utc(now_local.year, m)
        monthly.append(
            db.session.query(func.count(Incident.id)).filter(
                Incident.created_at >= start,
                Incident.created_at < end).scalar() or 0
        )
    return dict(
        total         = db.session.query(func.count(Incident.id)).scalar() or 0,
        type_counts   = Counter(grouped(Incident.incident_type)),
        zone_counts   = Counter({k: v for k, v in grouped(Incident.zone).items() if k}),
        sev_counts    = Counter(grouped(Incident.severity)),
        status_counts = Counter(grouped(Incident.status)),
        monthly       = monthly,
    )

ZONES = ['Purok 1','Purok 2','Purok 3','Purok 4','Purok 5','Purok 6']
TYPES = ['Theft','Assault','Noise Disturbance','Drug-Related','Vandalism','Domestic Violence','Trespassing','Other']
TYPE_PRESETS = [t for t in TYPES if t != 'Other']
SEVERITIES = ['Low','Medium','High','Critical']
STATUSES = ['Open','Ongoing','Resolved','Closed']
ROLES = ('captain', 'secretary')


def parse_incident_datetime(value):
    """Parse a ``datetime-local`` value as a naive PHT wall-clock time.

    A blank or malformed value falls back to the current Philippine time, not
    UTC, because ``Incident.incident_date`` is a PHT field.
    """
    try:
        return datetime.strptime((value or '').strip(), '%Y-%m-%dT%H:%M')
    except (ValueError, TypeError):
        return phtnow()


def parse_age(value):
    """Return an optional age integer. Validation happens separately."""
    raw = (value or '').strip()
    if not raw:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def validate_age(value, label):
    """Return an error message for an invalid age, else ``None``."""
    raw = (value or '').strip()
    if not raw:
        return None
    try:
        age = int(raw)
    except (TypeError, ValueError):
        return f'{label} age must be a whole number.'
    if not 0 <= age <= 120:
        return f'{label} age must be between 0 and 120.'
    return None


def parse_birthday(value):
    """Return ``(date_or_None, error)`` for a resident birthday."""
    raw = (value or '').strip()
    if not raw:
        return None, None
    try:
        born = datetime.strptime(raw, '%Y-%m-%d').date()
    except (TypeError, ValueError):
        return None, 'Birthday must be a valid date (YYYY-MM-DD).'
    if born > date.today():
        return None, 'Birthday cannot be in the future.'
    if born.year < 1900:
        return None, 'Birthday must be in or after 1900.'
    return born, None


def validate_contact(value, label='Contact number'):
    """Reject obviously invalid contact numbers without over-constraining formats."""
    raw = (value or '').strip()
    if not raw or raw.lower() in ('none', 'null'):
        return None
    if any(ch.isalpha() for ch in raw):
        return f'{label} must contain digits only (spaces, +, -, and parentheses are allowed).'
    if sum(ch.isdigit() for ch in raw) < 7:
        return f'{label} looks too short. Enter at least 7 digits.'
    return None


def validate_incident_form(form, editing=False):
    """Server-side checks for values the browser form claims to enforce."""
    if not (form.get('incident_type') or '').strip():
        return 'Incident type is required.'
    if not resolve_incident_type(form).strip():
        return 'Incident type is required.'
    if ((form.get('incident_type') or '').strip() == 'Other'
            and not (form.get('incident_type_other') or '').strip()):
        return 'Please specify the incident type when "Other" is selected.'
    if (form.get('severity') or 'Low') not in SEVERITIES:
        return 'Invalid severity level.'
    for field, label in (('complainant_age', 'Complainant'), ('respondent_age', 'Respondent')):
        error = validate_age(form.get(field), label)
        if error:
            return error
    contact_error = validate_contact(form.get('complainant_contact'), 'Complainant contact number')
    if contact_error:
        return contact_error
    if form.get('zone') and form.get('zone') not in ZONES:
        return 'Invalid purok selected.'
    if editing and form.get('status') and form.get('status') not in STATUSES:
        return 'Invalid case status.'
    return None


def resolve_incident_type(form):
    """Return the incident type, substituting the free-text value when 'Other' is chosen."""
    t = (form.get('incident_type') or '').strip()
    if t == 'Other':
        t = (form.get('incident_type_other') or '').strip()[:100] or 'Other'
    return t

def incident_type_options():
    """Preset types plus any custom types already saved in the database."""
    custom = sorted({t for (t,) in db.session.query(Incident.incident_type).distinct().all()
                     if t and t not in TYPES})
    return TYPES + custom

def threat_forecast():
    cutoff = utcnow() - timedelta(days=30)
    recent = Incident.query.filter(Incident.created_at >= cutoff).all()
    sev_w = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
    rows = []
    for z in ZONES:
        zone_r = [inc for inc in recent if inc.zone == z]
        cnt30 = len(zone_r)
        score = sum(sev_w.get(inc.severity or 'Low', 1) for inc in zone_r)
        if score >= 12 or cnt30 >= 5:
            lvl = 'CRITICAL'
        elif score >= 7 or cnt30 >= 3:
            lvl = 'HIGH'
        elif score >= 3 or cnt30 >= 1:
            lvl = 'MODERATE'
        else:
            lvl = 'LOW'
        rows.append({'zone': z, 'count': cnt30, 'score': score, 'level': lvl})
    return rows


def incident_local_time(incident_date, created_at):
    """Return an incident's Philippine-time timestamp without shifting it.

    ``incident_date`` is stored as a naive PHT wall-clock value (it comes from
    the form's ``datetime-local`` input and from CSV "Date Filed"). It must not
    be passed through ``as_ph_time()``, which treats naive values as UTC and
    would add eight hours, pushing late-evening incidents into the next day or
    month. ``created_at`` is stored as naive UTC, so only that fallback is
    converted to PHT.
    """
    if incident_date is not None:
        if incident_date.tzinfo is not None:
            return incident_date.astimezone(PH_TZ)
        return incident_date
    if created_at is None:
        return None
    return as_ph_time(created_at)


def ml_threat_forecast():
    """Return the learned forecast, or an ``available: False`` stub.

    Only three non-identifying fields are read from each incident: purok,
    severity, and date. Names, contacts, addresses, and narrative descriptions
    never enter the model, and nothing leaves the barangay PC. When the ML
    libraries are missing or the history is too thin, ``build_forecast``
    returns an unavailable stub and the dashboard keeps the rule-based card.

    ``build_forecast`` trains only on complete calendar months. Passing the
    current PHT time as ``as_of`` makes the still-open month's data ineligible
    for training, so month-to-date reporting cannot leak into the backtest.
    """
    records = []
    rows = db.session.query(
        Incident.zone, Incident.severity,
        Incident.incident_date, Incident.created_at,
    ).all()
    for zone, severity, incident_date, created_at in rows:
        when = incident_local_time(incident_date, created_at)
        if not when:
            continue
        records.append({
            'zone': zone,
            'severity': severity,
            'date': when,
        })
    return build_forecast(records, ZONES, as_of=datetime.now(PH_TZ))

@app.context_processor
def inject_shell():
    data = {'alert_count': 0, 'alert_items': []}
    try:
        if session.get('user_id'):
            q = Incident.query.filter(
                Incident.severity == 'Critical',
                Incident.status.in_(['Open', 'Ongoing'])
            ).order_by(Incident.created_at.desc())
            data['alert_items'] = q.limit(8).all()
            data['alert_count'] = q.count()
    except Exception:
        pass
    return data

# ── PAGES ─────────────────────────────────────────────────────────────────────


def calc_age(born):
    from datetime import date
    today = date.today()
    return today.year - born.year - ((today.month, today.day) < (born.month, born.day))


PH_TZ = timezone(timedelta(hours=8))  # Asia/Manila, GMT+8 (no DST)


def as_ph_time(value):
    """Return a stored UTC datetime as an aware Philippine-time datetime."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(PH_TZ)


def ph_local_to_utc(value):
    """Convert a naive Philippine wall-clock datetime to naive UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=PH_TZ)
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def ph_month_bounds_utc(year, month):
    """Return the naive-UTC ``[start, end)`` covering a PHT calendar month."""
    start_local = datetime(year, month, 1)
    end_local = datetime(year + (1 if month == 12 else 0), (month % 12) + 1, 1)
    return ph_local_to_utc(start_local), ph_local_to_utc(end_local)


def clean_optional_text(value):
    """Normalize optional form text.

    Older versions of the edit form rendered a missing value as the literal
    string ``"None"``. Treat that (and ``"null"``) as an empty field so those
    rows can be saved again, and store empty text as ``NULL``.
    """
    raw = (value or '').strip()
    if not raw or raw.lower() in ('none', 'null'):
        return None
    return raw


def format_ph_time(value, fmt='%b %d %Y, %I:%M %p'):
    """Render a stored UTC timestamp in Philippine time.

    Timestamps are written to the database in UTC. Converting only at display
    time keeps the audit trail correct even if the server or the barangay PC
    changes time zone, and it avoids corrupting historical rows.
    """
    value = as_ph_time(value)
    if not value:
        return '—'
    return value.strftime(fmt)


def barangay_identity():
    """Official report header, configurable per barangay via environment.

    The defaults are neutral placeholders. Set THREASENSE_BARANGAY_NAME,
    THREASENSE_MUNICIPALITY, THREASENSE_PROVINCE and THREASENSE_OFFICE on the
    deployment machine so the generated report carries the correct official
    header.
    """
    def _env(key, default=''):
        return (os.environ.get(key) or default).strip()

    def _place(value, kind):
        if not value:
            return ''
        lowered = value.lower()
        if lowered in ('national capital region', 'metro manila', 'ncr'):
            return value
        if lowered.startswith(('city of ', 'municipality of ', 'province of ')):
            return value
        return f'{kind} of {value}'

    barangay = _env('THREASENSE_BARANGAY_NAME', 'Sample')
    if barangay and not barangay.lower().startswith('barangay'):
        barangay = f'Barangay {barangay}'
    return {
        'barangay': barangay,
        'municipality': _place(_env('THREASENSE_MUNICIPALITY', 'Sample City'),
                               'Municipality'),
        'province': _place(_env('THREASENSE_PROVINCE', 'Sample Province'),
                           'Province'),
        'office': _env('THREASENSE_OFFICE', 'Office of the Punong Barangay'),
    }


app.jinja_env.filters['pht'] = format_ph_time

@app.route('/about')
@login_required
def about():
    return render_template('about.html')

# ── AUTH ──────────────────────────────────────────────────────────────────────

@app.route('/', methods=['GET','POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    wants_json = (request.headers.get('X-Requested-With') == 'XMLHttpRequest'
                  or request.accept_mimetypes.best == 'application/json')
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        retry_after = login_retry_after(username)
        if retry_after:
            message = ('Too many failed sign-in attempts. '
                       f'Try again in about {max(1, retry_after // 60)} minute(s).')
            if wants_json:
                resp = jsonify(ok=False, error=message)
                resp.status_code = 429
                resp.headers['Retry-After'] = str(retry_after)
                return resp
            flash(message, 'danger')
            resp = make_response(render_template('login.html'), 429)
            resp.headers['Retry-After'] = str(retry_after)
            return resp

        u = User.query.filter_by(username=username, is_active=True).first()
        if u and check_password_hash(u.password, request.form.get('password','')):
            clear_login_failures(username)
            # Rotate the session on sign-in while keeping the CSRF token the
            # page already holds. This prevents pre-login session data from
            # carrying into the authenticated session.
            csrf = session.get('_csrf_token')
            session.clear()
            if csrf:
                session['_csrf_token'] = csrf
            session.permanent = True
            session.update({'user_id':u.id,'username':u.username,'role':u.role,
                            'full_name':u.full_name,'auth_version':u.auth_version})
            log_action('LOGIN','Auth',f'User {u.username} logged in')
            if wants_json:
                # The login page plays a short success animation, then navigates.
                return jsonify(ok=True, name=(u.full_name or u.username),
                               next=url_for('dashboard'))
            return redirect(url_for('dashboard'))
        record_login_failure(username)
        if wants_json:
            return jsonify(ok=False, error='Invalid username or password.'), 401
        flash('Invalid username or password.','danger')
    logged_out = request.method == 'GET' and request.args.get('logged_out') == '1'
    return render_template('login.html', logged_out=logged_out)

@app.route('/logout', methods=['GET','POST'])
@login_required
def logout():
    # GET only shows a confirmation page. The actual sign-out is a POST with
    # the session CSRF token, so another site cannot log the user out.
    if request.method == 'GET':
        return render_template('logout.html')
    log_action('LOGOUT','Auth')
    session.clear()
    return redirect(url_for('login', logged_out=1))

# ── DASHBOARD ─────────────────────────────────────────────────────────────────

@app.route('/dashboard')
@login_required
def dashboard():
    d = get_analytics_data()
    forecast = threat_forecast()
    ml_forecast = ml_threat_forecast()
    hotspot = max(forecast, key=lambda r: r['score']) if forecast else None
    return render_template('dashboard.html',
        total_incidents = d['total'],
        # "Open cases" means anything still awaiting resolution.
        open_incidents  = d['status_counts'].get('Open', 0) + d['status_counts'].get('Ongoing', 0),
        resolved        = d['status_counts'].get('Resolved', 0) + d['status_counts'].get('Closed', 0),
        critical        = d['sev_counts'].get('Critical',0),
        recent_incidents= Incident.query.order_by(Incident.created_at.desc()).limit(6).all(),
        zone_counts     = {z: d['zone_counts'].get(z,0) for z in ZONES},
        type_counts     = dict(d['type_counts']),
        monthly         = d['monthly'],
        forecast        = forecast,
        hotspot         = hotspot,
        ml_forecast     = ml_forecast,
    )

# ── INCIDENTS ─────────────────────────────────────────────────────────────────

def incident_purok_breakdown():
    """Totals and incident-type breakdown per purok for the incidents page."""
    rows = (db.session.query(
                Incident.zone, Incident.incident_type, Incident.status,
                db.func.count(Incident.id))
            .group_by(Incident.zone, Incident.incident_type, Incident.status)
            .all())

    types_by_zone, open_by_zone = {}, {}
    for zone, itype, status, count in rows:
        zone_key = (zone or '').strip() or 'Unassigned'
        type_key = (itype or '').strip() or 'Unspecified'
        types_by_zone.setdefault(zone_key, {}).setdefault(type_key, 0)
        types_by_zone[zone_key][type_key] += int(count)
        if status in ('Open', 'Ongoing'):
            open_by_zone[zone_key] = open_by_zone.get(zone_key, 0) + int(count)

    zones = list(ZONES)
    zones += sorted(z for z in types_by_zone if z not in zones)
    max_total = max((sum(v.values()) for v in types_by_zone.values()), default=0) or 1

    out = []
    for zone in zones:
        types = types_by_zone.get(zone, {})
        total = sum(types.values())
        ordered = sorted(types.items(), key=lambda kv: (-kv[1], kv[0].casefold()))
        out.append({
            'zone': zone,
            'total': total,
            'open': open_by_zone.get(zone, 0),
            'top_type': ordered[0][0] if ordered else None,
            'share': round(total * 100 / max_total),
            'types': [{'type': name, 'count': n,
                       'pct': round(n * 100 / total) if total else 0}
                      for name, n in ordered],
        })
    return out


@app.route('/incidents')
@login_required
def incidents():
    sf = request.args.get('status',''); q = (request.args.get('q') or '').strip()
    sev = request.args.get('severity',''); itype = request.args.get('type','')
    purok = (request.args.get('purok') or '').strip()
    page = request.args.get('page', type=int) or 1
    qry = Incident.query
    if sf: qry = qry.filter_by(status=sf)
    if sev: qry = qry.filter_by(severity=sev)
    if itype: qry = qry.filter_by(incident_type=itype)
    if purok:
        if purok == 'Unassigned':
            qry = qry.filter(db.or_(Incident.zone.is_(None), Incident.zone == ''))
        else:
            qry = qry.filter_by(zone=purok)

    if q:
        # Encrypted fields cannot be searched in SQL, so the plaintext filters
        # above still narrow the scan; results are then paged in memory.
        needle = q.lower()
        matches = [
            i for i in qry.order_by(Incident.created_at.desc()).all()
            if needle in ' '.join([
                i.blotter_no or '', i.incident_type or '', i.zone or '',
                i.complainant or '', i.respondent or '', i.status or ''
            ]).lower()
        ]
        rows, total, page, pages = paginate_list(matches, page)
    else:
        rows, total, page, pages = paginate_query(
            qry, page, order_by=Incident.created_at.desc())

    return render_template('incidents.html', incidents=rows, status_filter=sf, q=q,
                           severity_filter=sev, type_filter=itype, types=incident_type_options(),
                           purok_filter=purok, purok_breakdown=incident_purok_breakdown(),
                           total=total, page=page, pages=pages)

@app.route('/incidents/add', methods=['GET','POST'])
@login_required
def add_incident():
    if request.method == 'POST':
        error = validate_incident_form(request.form)
        if error:
            flash(error, 'danger')
            return render_template('incident_form.html', incident=None), 400
        inc = Incident(
            incident_type = resolve_incident_type(request.form)[:100],
            description   = clean_optional_text(request.form.get('description')),
            complainant   = clean_optional_text(request.form.get('complainant')),
            complainant_age = parse_age(request.form.get('complainant_age')),
            complainant_address = clean_optional_text(request.form.get('complainant_address')),
            complainant_contact = clean_optional_text(request.form.get('complainant_contact')),
            respondent    = clean_optional_text(request.form.get('respondent')),
            respondent_age = parse_age(request.form.get('respondent_age')),
            respondent_address = clean_optional_text(request.form.get('respondent_address')),
            location      = clean_optional_text(request.form.get('location')),
            responder     = clean_optional_text(request.form.get('responder')),
            zone          = request.form.get('zone') or None,
            incident_date = parse_incident_datetime(request.form.get('incident_date')),
            severity      = request.form.get('severity','Low'),
            status        = 'Open',
            created_by    = session['user_id'])
        assign_blotter_no(inc)
        db.session.commit()
        log_action('ADD_INCIDENT','Incidents',f'Blotter {inc.blotter_no} filed')
        flash(f'Blotter {inc.blotter_no} filed!','success')
        return redirect(url_for('incidents'))
    return render_template('incident_form.html', incident=None)

@app.route('/incidents/edit/<token>', methods=['GET','POST'])
@login_required
@role_required('captain','secretary')
def edit_incident(token):
    id = dec_id(token)
    if id is None:
        abort(404)
    inc = Incident.query.get_or_404(id)
    if request.method == 'POST':
        error = validate_incident_form(request.form, editing=True)
        if error:
            flash(error, 'danger')
            return render_template('incident_form.html', incident=inc), 400
        inc.incident_type=resolve_incident_type(request.form)[:100]
        inc.description=clean_optional_text(request.form.get('description'))
        inc.complainant=clean_optional_text(request.form.get('complainant'))
        inc.respondent=clean_optional_text(request.form.get('respondent'))
        inc.complainant_age=parse_age(request.form.get('complainant_age'))
        inc.respondent_age=parse_age(request.form.get('respondent_age'))
        inc.respondent_address=clean_optional_text(request.form.get('respondent_address'))
        inc.complainant_address=clean_optional_text(request.form.get('complainant_address'))
        inc.complainant_contact=clean_optional_text(request.form.get('complainant_contact'))
        inc.location=clean_optional_text(request.form.get('location'))
        inc.zone=request.form.get('zone') or None
        inc.responder=clean_optional_text(request.form.get('responder'))
        inc.severity=request.form.get('severity','Low')
        if request.form.get('incident_date'):
            inc.incident_date = parse_incident_datetime(request.form.get('incident_date'))
        old=inc.status; inc.status=request.form.get('status', inc.status) or inc.status
        if inc.status in ('Resolved','Closed'):
            if old not in ('Resolved','Closed') or inc.resolved_at is None:
                inc.resolved_at=utcnow()
        else:
            inc.resolved_at=None
        db.session.commit()
        log_action('EDIT_INCIDENT','Incidents',f'Updated {inc.blotter_no}')
        flash('Incident updated!','success')
        return redirect(url_for('incidents'))
    return render_template('incident_form.html', incident=inc)

@app.route('/incidents/view/<token>')
@login_required
def view_incident(token):
    id = dec_id(token)
    if id is None:
        abort(404)
    return render_template('incident_view.html', incident=Incident.query.get_or_404(id))

# ── ANALYTICS ─────────────────────────────────────────────────────────────────

@app.route('/api/search')
@login_required
def api_search():
    q = (request.args.get('q') or '').strip().lower()
    incidents, residents = [], []
    if len(q) >= 2:
        # No silent row cap: the old 250/400 limit made older records
        # unsearchable. Decryption is the cost; keep result lists at 8.
        for i in Incident.query.order_by(Incident.created_at.desc()).all():
            hay = ' '.join([i.blotter_no or '', i.incident_type or '', i.zone or '',
                            i.complainant or '', i.respondent or '', i.status or '']).lower()
            if q in hay:
                incidents.append({
                    'blotter': i.blotter_no, 'type': i.incident_type,
                    'status': i.status, 'url': url_for('view_incident', token=enc_id(i.id))
                })
            if len(incidents) >= 8:
                break
        for r in Resident.query.all():
            hay = ' '.join([r.full_name or '', r.purok or '', r.contact or '']).lower()
            if q in hay:
                residents.append({
                    'name': r.full_name, 'purok': r.purok,
                    'url': url_for('view_resident_profile', token=enc_id(r.id))
                })
            if len(residents) >= 8:
                break
    return jsonify({'incidents': incidents, 'residents': residents})


@app.route('/api/residents/suggest')
@login_required
def api_resident_suggest():
    q = (request.args.get('q') or '').strip().lower()
    out = []
    if len(q) >= 2:
        for r in Resident.query.filter_by(status='Active').all():
            if q in (r.full_name or '').lower():
                out.append({'name': r.full_name, 'purok': r.purok,
                            'age': calc_age(r.birthday) if r.birthday else None})
            if len(out) >= 8:
                break
    return jsonify(out)


@app.route('/api/residents/heads')
@login_required
def api_resident_heads():
    """Searchable household-head lookup keyed on the visible Resident No.

    Names are encrypted at rest, so matching happens after decryption. The
    response carries an encrypted token, never a raw database ID, so the form
    cannot be used to link an arbitrary resident.
    """
    q = (request.args.get('q') or '').strip().lower()
    exclude_raw = (request.args.get('exclude') or '').strip()
    exclude_id = dec_id(exclude_raw) if exclude_raw else None

    heads = active_household_heads()
    duplicate_names = frozenset(
        name for name, count in Counter(
            (h.full_name or '').strip().lower() for h in heads
        ).items() if count > 1
    )

    out = []
    terms = [t for t in q.split() if t]
    for h in heads:
        if exclude_id is not None and h.id == exclude_id:
            continue
        if terms:
            haystack = f"{h.code} {h.display_name} {h.purok or ''}".lower()
            # Every word must match, so "maria purok 4" narrows to one head.
            if not all(term in haystack for term in terms):
                continue
        out.append(resident_head_payload(h, duplicate_names))
        if len(out) >= 20:
            break
    return jsonify(out)


@app.route('/analytics')
@login_required
def analytics():
    d = get_analytics_data()
    sev_order    = ['Critical','High','Medium','Low']
    status_order = ['Open','Ongoing','Resolved','Closed']
    stats = {
        'total':     d['total'],
        'active':    d['status_counts'].get('Open', 0) + d['status_counts'].get('Ongoing', 0),
        'resolved':  d['status_counts'].get('Resolved', 0) + d['status_counts'].get('Closed', 0),
        'critical':  d['sev_counts'].get('Critical', 0),
        'residents': Resident.query.count(),
        'households': Resident.query.filter_by(is_household_head=True).count(),
    }
    return render_template('analytics.html',
        stats         = stats,
        snapshot_at   = format_ph_time(utcnow(), '%b %d, %Y · %I:%M %p'),
        zone_names    = ZONES,
        zone_data     = [d['zone_counts'].get(z,0) for z in ZONES],
        type_names    = TYPES,
        type_data     = [d['type_counts'].get(t,0) for t in TYPES],
        severity_data = {s: d['sev_counts'].get(s,0) for s in sev_order},
        monthly_data  = d['monthly'],
        status_data   = {s: d['status_counts'].get(s,0) for s in status_order},
        ml_forecast   = ml_threat_forecast(),
    )

# ── REPORTS ───────────────────────────────────────────────────────────────────

@app.route('/reports/monthly')
@login_required
def monthly_report():
    now = datetime.now(PH_TZ)
    try:
        year = int(request.args.get('year', now.year))
    except Exception:
        year = now.year
    try:
        month = int(request.args.get('month', now.month))
    except Exception:
        month = now.month
    month = max(1, min(12, month))

    # created_at is UTC; the report month is a Philippine calendar month.
    start_utc, end_utc = ph_month_bounds_utc(year, month)
    qry = Incident.query.filter(
        Incident.created_at >= start_utc,
        Incident.created_at < end_utc
    ).order_by(Incident.created_at.desc())
    rows = qry.all()

    type_counts = Counter(i.incident_type for i in rows)
    zone_counts = Counter(i.zone for i in rows if i.zone)
    sev_counts = Counter(i.severity for i in rows)
    status_counts = Counter(i.status for i in rows)

    month_name = datetime(year, month, 1).strftime('%B')
    return render_template(
        'monthly_report.html',
        year=year,
        month=month,
        month_name=month_name,
        incidents=rows,
        total=len(rows),
        type_counts=dict(type_counts),
        zone_counts=dict(zone_counts),
        sev_counts=dict(sev_counts),
        status_counts=dict(status_counts),
    )

# ── PDF REPORT ────────────────────────────────────────────────────────────────

def _pdf_fonts():
    """Register a modern sans-serif when available; fall back to Helvetica."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    if 'ThreaSans' in pdfmetrics.getRegisteredFontNames():
        return 'ThreaSans', 'ThreaSans-Bold', 'ThreaSans-Italic'
    win = os.path.join(os.environ.get('WINDIR', r'C:\Windows'), 'Fonts')
    candidates = {
        'ThreaSans':       [os.path.join(win, 'segoeui.ttf'),  '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'],
        'ThreaSans-Bold':  [os.path.join(win, 'segoeuib.ttf'), '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'],
        'ThreaSans-Italic':[os.path.join(win, 'segoeuii.ttf'), '/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf'],
    }
    ok = True
    for name, paths in candidates.items():
        found = False
        for path in paths:
            if os.path.exists(path):
                try:
                    pdfmetrics.registerFont(TTFont(name, path))
                    found = True
                    break
                except Exception:
                    pass
        if not found:
            ok = False
    if not ok:
        return 'Helvetica', 'Helvetica-Bold', 'Helvetica-Oblique'
    try:
        pdfmetrics.registerFontFamily('ThreaSans', normal='ThreaSans',
                                      bold='ThreaSans-Bold', italic='ThreaSans-Italic',
                                      boldItalic='ThreaSans-Bold')
    except Exception:
        pass
    return 'ThreaSans', 'ThreaSans-Bold', 'ThreaSans-Italic'


@app.route('/report/pdf')
@login_required
def generate_pdf():
    """Build a formal, print-ready barangay report from live records.

    The layout follows the conventions of a Philippine barangay/audit report:
    official header, report reference, period covered, document control,
    objectives/scope/methodology, findings and recommendations, and sign-off.
    All figures are computed at request time from the ThreaSense database.
    """
    from xml.sax.saxutils import escape as _esc
    from reportlab.pdfgen import canvas as _pdf_canvas

    d = get_analytics_data()
    all_inc = Incident.query.order_by(Incident.created_at.desc()).all()
    all_res = Resident.query.all()
    total_i = d['total']
    total_r = len(all_res)

    identity = barangay_identity()
    barangay_line = identity['barangay']
    office_line = identity['office']
    province_line = identity['province']
    municipality_line = identity['municipality']

    now_utc = utcnow()
    now_local = as_ph_time(now_utc)
    now_pht = format_ph_time(now_utc, '%B %d, %Y at %I:%M %p')
    today_pht = format_ph_time(now_utc, '%B %d, %Y')
    report_no = 'TS-' + format_ph_time(now_utc, '%Y-%m%d-%H%M')
    year = now_local.year
    earliest_local = min((as_ph_time(i.created_at) for i in all_inc if i.created_at), default=None)
    if earliest_local and earliest_local.year < year:
        period = f"{earliest_local.strftime('%B %d, %Y')} to {today_pht}"
    else:
        period = f'January 01, {year} to {today_pht}'

    prepared_name = (session.get('full_name') or session.get('username')
                     or 'Authorized Barangay Personnel').strip()
    role_raw = (session.get('role') or '').strip().lower()
    role_label = {
        'captain': 'Barangay Captain',
        'secretary': 'Barangay Secretary',
        'staff': 'Barangay Staff',
    }.get(role_raw, role_raw.title() if role_raw else 'Authorized Personnel')

    # ── Palette (needed early for threat indicators) ─────────────────────────
    INK = colors.HexColor('#0f172a')
    NAVY = colors.HexColor('#0f172a')
    NAVY_2 = colors.HexColor('#1e293b')
    BLUE = colors.HexColor('#2563eb')
    SKY = colors.HexColor('#38bdf8')
    GOLD = colors.HexColor('#c8a24a')
    SLATE = colors.HexColor('#64748b')
    LINE = colors.HexColor('#e2e8f0')
    CANVAS = colors.HexColor('#f8fafc')
    RED = colors.HexColor('#be123c')
    GREEN = colors.HexColor('#047857')
    ORANGE = colors.HexColor('#b45309')

    # ── Core metrics ─────────────────────────────────────────────────────────
    active_r = sum(1 for r in all_res if r.status == 'Active')
    hh_count = sum(1 for r in all_res if r.is_household_head)
    new_res_m = sum(
        1 for r in all_res
        if r.created_at and as_ph_time(r.created_at).year == year
        and as_ph_time(r.created_at).month == now_local.month
    )
    open_i = d['status_counts'].get('Open', 0)
    ongoing_i = d['status_counts'].get('Ongoing', 0)
    resolved_i = d['status_counts'].get('Resolved', 0)
    closed_i = d['status_counts'].get('Closed', 0)
    active_i = open_i + ongoing_i
    settled_i = resolved_i + closed_i
    critical_i = d['sev_counts'].get('Critical', 0)
    high_i = d['sev_counts'].get('High', 0)
    settlement_rate = (settled_i / total_i * 100) if total_i else 0.0
    unassigned_purok = sum(1 for r in all_res if not r.purok)
    unassigned_inc = sum(1 for i in all_inc if not i.zone)

    type_rank = d['type_counts'].most_common()
    zone_rank = d['zone_counts'].most_common()
    top_type, top_type_n = type_rank[0] if type_rank else ('No incidents recorded', 0)
    top_zone, top_zone_n = zone_rank[0] if zone_rank else ('No purok concentration', 0)
    top_type_pct = (top_type_n / total_i * 100) if total_i else 0.0
    top_zone_pct = (top_zone_n / total_i * 100) if total_i else 0.0

    # Monthly counts are converted to PHT so a record filed after 4 PM UTC
    # does not fall into the previous month.
    monthly = [0] * 12
    for inc in all_inc:
        if not inc.created_at:
            continue
        local = as_ph_time(inc.created_at)
        if local.year == year:
            monthly[local.month - 1] += 1

    # 30-day threat indicators.
    sev_w = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
    recent = [i for i in all_inc if i.created_at and i.created_at >= now_utc - timedelta(days=30)]
    recent_score = sum(sev_w.get(i.severity or 'Low', 1) for i in recent)

    def _level(count, score):
        if score >= 12 or count >= 5:
            return 'CRITICAL', RED, 'Immediate intervention required'
        if score >= 7 or count >= 3:
            return 'HIGH', colors.HexColor('#e11d48'), 'Increase patrol frequency'
        if score >= 3 or count >= 1:
            return 'MODERATE', ORANGE, 'Monitor closely'
        return 'LOW', GREEN, 'Routine monitoring sufficient'

    if recent_score >= 24 or len(recent) >= 10:
        posture, posture_color = 'ELEVATED', RED
        posture_note = ('Current volume and severity warrant heightened patrol visibility, '
                        'immediate review of open critical cases, and weekly monitoring.')
    elif recent_score >= 12 or len(recent) >= 5:
        posture, posture_color = 'GUARDED', colors.HexColor('#e11d48')
        posture_note = ('The barangay should maintain increased patrol presence and resolve '
                        'the oldest open cases before the next reporting cycle.')
    elif recent_score >= 4 or len(recent) >= 1:
        posture, posture_color = 'MODERATE', ORANGE
        posture_note = ('Incident activity is within a manageable range. Continue routine '
                        'patrols and monitor recurring incident types.')
    else:
        posture, posture_color = 'LOW', GREEN
        posture_note = ('No recent incident activity was recorded. Maintain baseline patrols '
                        'and routine monitoring.')

    # ── Styles ───────────────────────────────────────────────────────────────
    FONT, FBOLD, FITAL = _pdf_fonts()
    styles = getSampleStyleSheet()

    title_s = ParagraphStyle('T', parent=styles['Normal'], fontSize=30, textColor=colors.white,
                             spaceAfter=2, fontName='Times-Bold', leading=34, alignment=1)
    sub_s = ParagraphStyle('S', parent=styles['Normal'], fontSize=10,
                           textColor=colors.HexColor('#cbd5e1'), spaceAfter=1, leading=14,
                           fontName='Times-Italic', alignment=1)
    h1_s = ParagraphStyle('H1', parent=styles['Normal'], fontSize=11.5, textColor=INK,
                          spaceBefore=0, spaceAfter=0, fontName=FBOLD, leading=15)
    h2_s = ParagraphStyle('H2', parent=styles['Normal'], fontSize=9.2, textColor=NAVY,
                          spaceBefore=4, spaceAfter=2, fontName=FBOLD, leading=12)
    body_s = ParagraphStyle('B', parent=styles['Normal'], fontSize=8.8,
                            textColor=colors.HexColor('#334155'), spaceAfter=5, leading=13.2,
                            fontName=FONT)
    small_s = ParagraphStyle('Sm', parent=styles['Normal'], fontSize=7.4, textColor=SLATE,
                             leading=10, fontName=FONT)
    note_s = ParagraphStyle('N', parent=styles['Normal'], fontSize=7.2,
                            textColor=colors.HexColor('#475569'), leading=10, fontName=FONT)
    cell_s = ParagraphStyle('C', parent=styles['Normal'], fontSize=7.5, leading=10, fontName=FONT)
    label_s = ParagraphStyle('L', parent=styles['Normal'], fontSize=6.8, textColor=SLATE,
                             fontName=FBOLD, leading=9)
    th_s = ParagraphStyle('TH', parent=styles['Normal'], fontSize=7.4, textColor=colors.white,
                          fontName=FBOLD, leading=9)
    cover_meta_v = ParagraphStyle('CM', parent=styles['Normal'], fontSize=7.8, textColor=INK,
                                  fontName=FBOLD, leading=10.5)
    toc_s = ParagraphStyle('TOC', parent=styles['Normal'], fontSize=8.4,
                           textColor=colors.HexColor('#334155'), fontName=FONT, leading=16)
    badge_s = ParagraphStyle('BD', parent=styles['Normal'], fontSize=8, textColor=colors.white,
                             fontName=FBOLD, alignment=1, leading=10)
    sig_head_s = ParagraphStyle('SGH', parent=styles['Normal'], fontSize=6.9,
                                textColor=colors.HexColor('#64748b'), fontName=FBOLD,
                                leading=9, alignment=1)
    sig_name_s = ParagraphStyle('SGN', parent=styles['Normal'], fontSize=9.4, textColor=INK,
                                fontName=FBOLD, leading=12, alignment=1)
    sig_role_s = ParagraphStyle('SGR', parent=styles['Normal'], fontSize=7.3,
                                textColor=colors.HexColor('#475569'),
                                fontName=FONT, leading=10, alignment=1)
    sig_date_s = ParagraphStyle('SGD', parent=styles['Normal'], fontSize=7.1,
                                textColor=colors.HexColor('#94a3b8'),
                                fontName=FONT, leading=10, alignment=1)

    story = []

    # ── Helpers ───────────────────────────────────────────────────────────────
    def _badge(top, bot, hex_c):
        d0 = Drawing(40, 40)
        d0.add(Circle(20, 20, 19, fillColor=colors.HexColor(hex_c), strokeColor=colors.HexColor(hex_c)))
        d0.add(Circle(20, 20, 15, fillColor=colors.white, strokeColor=colors.white))
        d0.add(String(20, 23, top, textAnchor='middle', fontName=FBOLD, fontSize=6.5,
                      fillColor=colors.HexColor(hex_c)))
        d0.add(String(20, 13, bot, textAnchor='middle', fontName=FBOLD, fontSize=7,
                      fillColor=colors.HexColor(hex_c)))
        return d0

    def _img(rel, max_cm=1.4):
        try:
            p = os.path.join(basedir, rel)
            if not os.path.exists(p):
                return None
            from reportlab.lib.utils import ImageReader
            iw, ih = ImageReader(p).getSize()
            scale = min(max_cm * cm / iw, max_cm * cm / ih)
            im = Image(p, width=iw * scale, height=ih * scale)
            im.hAlign = 'CENTER'
            return im
        except Exception:
            return None

    def bar(pct, color, width=6.0 * cm, height=0.30 * cm):
        """Proportional vector bar (no Unicode block glyphs)."""
        pct = max(0.0, min(100.0, float(pct or 0)))
        d0 = Drawing(width, height)
        d0.add(Rect(0, 0, width, height, fillColor=colors.HexColor('#eef2f7'),
                    strokeColor=None, rx=3, ry=3))
        if pct > 0:
            d0.add(Rect(0, 0, max(width * pct / 100.0, 2.0), height, fillColor=color,
                        strokeColor=None, rx=3, ry=3))
        return d0

    def sec_flow(num, title):
        badge = Table([[Paragraph(f'{num:02d}', badge_s)]], colWidths=[0.95 * cm],
                      rowHeights=[0.55 * cm])
        badge.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), BLUE),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 0), ('RIGHTPADDING', (0, 0), (-1, -1), 0),
            ('TOPPADDING', (0, 0), (-1, -1), 0), ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
            ('ROUNDEDCORNERS', [4, 4, 4, 4]),
        ]))
        head = Table([[badge, Paragraph(title, h1_s)]], colWidths=[1.15 * cm, 16.25 * cm])
        head.setStyle(TableStyle([
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 0), ('RIGHTPADDING', (0, 0), (-1, -1), 0),
            ('TOPPADDING', (0, 0), (-1, -1), 0), ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
        ]))
        return [head, HRFlowable(width='100%', thickness=0.6, color=LINE,
                                 spaceBefore=3, spaceAfter=7)]

    def sec(num, title):
        story.append(Spacer(1, 0.30 * cm))
        story.extend(sec_flow(num, title))

    def data_table(rows, col_w, header_color=NAVY):
        t = Table(rows, colWidths=col_w, repeatRows=1)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), header_color),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, -1), FONT), ('FONTNAME', (0, 0), (-1, 0), FBOLD),
            ('FONTSIZE', (0, 0), (-1, 0), 7.4), ('FONTSIZE', (0, 1), (-1, -1), 7.6),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [CANVAS, colors.white]),
            ('LINEBELOW', (0, 0), (-1, -1), 0.4, LINE),
            ('GRID', (0, 0), (-1, -1), 0.25, LINE),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 4.5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4.5),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ]))
        return t

    def section_table(title, intro, rows, col_w, styles_extra=None, keep=True):
        block = []
        if title:
            block.extend(sec_flow(title[0], title[1]))
        if intro:
            block.append(Paragraph(intro, body_s))
        t = data_table(rows, col_w)
        if styles_extra:
            t.setStyle(TableStyle(styles_extra))
        block.append(t)
        if keep:
            story.append(KeepTogether(block))
        else:
            story.append(block[0])
            story.extend(block[1:])

    def _narr(label, text, color=BLUE):
        story.append(Paragraph(
            f'<font color="{color.hexval().replace("0x", "#")}"><b>{label}</b></font> {text}',
            body_s))

    def _note(text):
        story.append(Paragraph(text, note_s))

    def monthly_chart(values, width=17.4 * cm, height=5.1 * cm):
        mlabels = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
                   'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
        d0 = Drawing(width, height)
        left = 0.7 * cm
        bottom = 1.0 * cm
        chart_h = height - 1.7 * cm
        maxv = max(values) or 1
        slot = (width - left - 0.2 * cm) / 12.0
        bar_w = slot * 0.56
        d0.add(Line(left, bottom, width - 0.2 * cm, bottom,
                    strokeColor=LINE, strokeWidth=0.7))
        for idx, val in enumerate(values):
            x = left + idx * slot + (slot - bar_w) / 2.0
            bh = (val / maxv) * chart_h
            if bh > 0:
                d0.add(Rect(x, bottom, bar_w, bh, fillColor=BLUE,
                            strokeColor=None, rx=2, ry=2))
                d0.add(String(x + bar_w / 2.0, bottom + bh + 0.12 * cm, str(val),
                              textAnchor='middle', fontName=FBOLD, fontSize=6.4,
                              fillColor=INK))
            else:
                d0.add(Rect(x, bottom, bar_w, 0.03 * cm, fillColor=colors.HexColor('#e2e8f0'),
                            strokeColor=None, rx=1, ry=1))
            d0.add(String(x + bar_w / 2.0, bottom - 0.42 * cm, mlabels[idx],
                          textAnchor='middle', fontName=FONT, fontSize=6.4,
                          fillColor=SLATE))
        return d0

    # ── Page decoration ───────────────────────────────────────────────────────
    def _decorate(canvas, doc):
        canvas.saveState()
        w, h = A4
        if doc.page == 1:
            band_h = 10.4 * cm
            canvas.setFillColor(NAVY)
            canvas.rect(0, h - band_h, w, band_h, stroke=0, fill=1)
            # Decorative circles, clipped to the navy band so they never spill
            # onto the white report body.
            canvas.saveState()
            clip = canvas.beginPath()
            clip.rect(0, h - band_h, w, band_h)
            canvas.clipPath(clip, stroke=0, fill=0)
            canvas.setFillColor(colors.HexColor('#16233f'))
            canvas.circle(w - 0.8 * cm, h - 0.8 * cm, 3.0 * cm, stroke=0, fill=1)
            canvas.setFillColor(colors.HexColor('#0b1220'))
            canvas.circle(0.6 * cm, h - 10.2 * cm, 2.1 * cm, stroke=0, fill=1)
            canvas.restoreState()
            canvas.setStrokeColor(GOLD)
            canvas.setLineWidth(1.0)
            canvas.line(0, h - band_h, w, h - band_h)

            # Two official seals, side by side: DILG (left) and the barangay
            # (right), separated by a thin gold rule. Seals are transparent
            # PNGs so they sit cleanly on the navy cover instead of showing a
            # white image box.
            seal_size = 1.72 * cm
            seal_gap = 1.02 * cm
            seals = [
                os.path.join(basedir, 'static', 'logos', 'dilg.png'),
                os.path.join(basedir, 'static', 'logos', 'barangay_seal.png'),
                os.path.join(basedir, 'static', 'logos', 'barangay.png'),
            ]
            pair_left = (w - (seal_size * 2 + seal_gap)) / 2.0
            seal_y = h - 3.30 * cm
            drawn = 0
            for path in seals:
                if not os.path.exists(path):
                    continue
                try:
                    canvas.drawImage(path, pair_left + drawn * (seal_size + seal_gap),
                                     seal_y, seal_size, seal_size, mask='auto',
                                     preserveAspectRatio=True)
                except Exception:
                    continue
                drawn += 1
                if drawn == 2:
                    break
            if drawn == 2:
                canvas.setStrokeColor(GOLD)
                canvas.setLineWidth(0.7)
                canvas.line(w / 2, seal_y + 0.30 * cm,
                            w / 2, seal_y + seal_size - 0.30 * cm)

            lines = [('REPUBLIC OF THE PHILIPPINES', 'Times-Roman', 10.8,
                      colors.HexColor('#e2e8f0'), 0.62, 0.55)]
            if province_line:
                lines.append((province_line, 'Times-Roman', 9.0,
                              colors.HexColor('#cbd5e1'), 0.50, 0.15))
            if municipality_line:
                lines.append((municipality_line, 'Times-Roman', 9.0,
                              colors.HexColor('#cbd5e1'), 0.50, 0.15))
            if barangay_line:
                lines.append((barangay_line.upper(), 'Times-Bold', 12.4, GOLD,
                              0.78, 0.70))
            lines.append((office_line.upper(), 'Times-Bold', 9.6,
                          colors.white, 0.60, 0.45))

            def _centered(text, font, size, color, y, track=0.0):
                """Centred text with optional letter-spacing (tracking)."""
                canvas.setFont(font, size)
                canvas.setFillColor(color)
                tx = canvas.beginText()
                tx.setFont(font, size)
                if track:
                    tx.setCharSpace(track)
                width = canvas.stringWidth(text, font, size) + track * max(0, len(text) - 1)
                tx.setTextOrigin((w - width) / 2.0, y)
                tx.textOut(text)
                canvas.drawText(tx)

            y = h - 3.85 * cm
            for text, font, size, color, gap, track in lines:
                _centered(text, font, size, color, y, track)
                y -= gap * cm

            rule_y = y - 0.22 * cm
            canvas.setStrokeColor(GOLD)
            canvas.setLineWidth(1.0)
            canvas.line(w / 2 - 3.6 * cm, rule_y, w / 2 + 3.6 * cm, rule_y)

            _centered('COMPREHENSIVE BARANGAY REPORT', 'Times-Bold', 21,
                      colors.white, rule_y - 1.02 * cm, 0.25)
            _centered('Incident, Resident, and Peace-and-Order Review',
                      'Times-Italic', 10, colors.HexColor('#cbd5e1'),
                      rule_y - 1.50 * cm)
            _centered(f'Report No. {report_no}   |   {period}', FONT, 7.8,
                      colors.HexColor('#94a3b8'), rule_y - 1.94 * cm)

            canvas.setFont(FONT, 6.6)
            canvas.setFillColor(SLATE)
            canvas.drawCentredString(w / 2, 0.95 * cm,
                                     'Generated by ThreaSense  |  Confidential - for official barangay use only')
            canvas.restoreState()
            return

        canvas.setFillColor(BLUE)
        canvas.setFont(FBOLD, 7.5)
        canvas.drawString(1.8 * cm, h - 1.05 * cm, 'ThreaSense')
        canvas.setFillColor(SLATE)
        canvas.setFont(FONT, 7.5)
        canvas.drawString(3.45 * cm, h - 1.05 * cm, 'Comprehensive Barangay Report')
        canvas.drawRightString(w - 1.8 * cm, h - 1.05 * cm, f'Report No. {report_no}')
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.5)
        canvas.line(1.8 * cm, h - 1.3 * cm, w - 1.8 * cm, h - 1.3 * cm)
        canvas.line(1.8 * cm, 1.15 * cm, w - 1.8 * cm, 1.15 * cm)
        canvas.setFont(FONT, 6.8)
        canvas.setFillColor(SLATE)
        canvas.drawString(1.8 * cm, 0.85 * cm,
                          'CONFIDENTIAL - For official barangay use only')
        canvas.restoreState()

    # ── COVER BODY (the navy header is drawn by _decorate) ───────────────────
    story += [
        Spacer(1, 8.9 * cm),
        Paragraph('<font color="#2563eb"><b>DOCUMENT CONTROL</b></font>', label_s),
        Spacer(1, 0.12 * cm),
    ]

    cover_meta = Table([
        [Paragraph('REPORT NO.', label_s), Paragraph('PERIOD COVERED', label_s),
         Paragraph('GENERATED (PHT / GMT+8)', label_s), Paragraph('CLASSIFICATION', label_s)],
        [Paragraph(report_no, cover_meta_v), Paragraph(period, cover_meta_v),
         Paragraph(now_pht, cover_meta_v),
         Paragraph('CONFIDENTIAL', ParagraphStyle('cv', parent=cover_meta_v, textColor=RED))],
        [Paragraph('PREPARED BY', label_s), Paragraph('OFFICE', label_s),
         Paragraph('DATA SOURCE', label_s), Paragraph('DISTRIBUTION', label_s)],
        [Paragraph(f'{_esc(prepared_name)}<br/><font size=6.5 color="#64748b">{_esc(role_label)}</font>',
                   cover_meta_v),
         Paragraph(_esc(office_line), cover_meta_v),
         Paragraph('ThreaSense incident, resident &amp; household records', cover_meta_v),
         Paragraph('Punong Barangay and Barangay Council', cover_meta_v)],
    ], colWidths=[4.35 * cm] * 4)
    cover_meta.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), CANVAS),
        ('BACKGROUND', (0, 2), (-1, 2), CANVAS),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('PADDING', (0, 0), (-1, -1), 7),
        ('LINEAFTER', (0, 0), (-2, -1), 0.5, LINE),
        ('LINEBELOW', (0, 0), (-1, 0), 0.5, LINE),
        ('LINEBELOW', (0, 2), (-1, 2), 0.5, LINE),
        ('BOX', (0, 0), (-1, -1), 0.6, LINE),
    ]))
    story += [cover_meta, Spacer(1, 0.55 * cm),
              Paragraph('<font color="#2563eb"><b>CONTENTS</b></font>', label_s),
              Spacer(1, 0.12 * cm)]

    contents = [
        '01  Executive Summary', '02  Objectives, Scope &amp; Methodology',
        '03  Resident Statistics', '04  Household Overview',
        '05  Incident Type Analysis', '06  Purok Incident Analysis',
        '07  Severity Level Breakdown', '08  Case Status Overview',
        '09  Threat Assessment &amp; Forecast', '10  Monthly Incident Trend',
        '11  Findings &amp; Recommendations', '12  Blotter Record Overview',
        '13  Certification &amp; Sign-off',
    ]
    left = contents[:7]
    right = contents[7:] + [''] * (7 - len(contents[7:]))
    toc_rows = [[Paragraph(left[i], toc_s), Paragraph(right[i], toc_s)] for i in range(7)]
    toc = Table(toc_rows, colWidths=[8.7 * cm] * 2)
    toc.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (-1, -1), 0), ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('TOPPADDING', (0, 0), (-1, -1), 0), ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
        ('LINEBELOW', (0, 0), (-1, -1), 0.4, LINE),
    ]))
    cover_note = Table([[Paragraph(
        '<b>How to read this report.</b> This document consolidates the barangay\'s official '
        'incident, resident, and household records. Figures reflect the ThreaSense database at the '
        'time of generation. Threat levels are rule-based prioritisation indicators, not a '
        'prediction of future incidents. Personal information in this report is confidential and '
        'must be handled in accordance with the Data Privacy Act of 2012 (RA 10173).', note_s)]],
        colWidths=[17.4 * cm])
    cover_note.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), CANVAS),
        ('BOX', (0, 0), (-1, -1), 0.5, LINE),
        ('LEFTPADDING', (0, 0), (-1, -1), 10), ('RIGHTPADDING', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 9), ('BOTTOMPADDING', (0, 0), (-1, -1), 9),
    ]))
    story += [toc, Spacer(1, 0.45 * cm), cover_note, PageBreak()]

    # ═══════════════════════════════════════════════════════════════════════
    # 1 - EXECUTIVE SUMMARY
    # ═══════════════════════════════════════════════════════════════════════
    sec(1, 'EXECUTIVE SUMMARY')

    kpi_meta = [
        ('TOTAL INCIDENTS', total_i, '#eef2ff', '#c7d2fe', '#4338ca'),
        ('ACTIVE CASES', active_i, '#fffbeb', '#fde68a', '#b45309'),
        ('RESOLVED / CLOSED', settled_i, '#ecfdf5', '#a7f3d0', '#047857'),
        ('CRITICAL INCIDENTS', critical_i, '#fff1f2', '#fecdd3', '#be123c'),
    ]

    def kpi_cards():
        hdr = [Paragraph(f'<b>{m[0]}</b>', label_s) for m in kpi_meta]
        val = [Paragraph(f'<font size=22 color="{m[4]}"><b>{m[1]:,}</b></font>',
                         ParagraphStyle('kn', parent=styles['Normal'], alignment=1,
                                        fontName=FBOLD, leading=26))
               for m in kpi_meta]
        t = Table([hdr, val], colWidths=[4.35 * cm] * 4)
        ts_list = [('ALIGN', (0, 0), (-1, -1), 'CENTER'), ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                   ('PADDING', (0, 0), (-1, -1), 7), ('ROUNDEDCORNERS', [10, 10, 10, 10])]
        for i, m in enumerate(kpi_meta):
            ts_list += [('BACKGROUND', (i, 0), (i, 0), colors.HexColor(m[2])),
                        ('BACKGROUND', (i, 1), (i, 1), colors.white),
                        ('LINEABOVE', (i, 0), (i, 0), 2.0, colors.HexColor(m[4])),
                        ('LINEBELOW', (i, 0), (i, 0), 0.5, colors.HexColor(m[3])),
                        ('LINEAFTER', (i, 0), (i, 1), 0.5, LINE)]
        t.setStyle(TableStyle(ts_list))
        return t

    story += [kpi_cards(), Spacer(1, 0.30 * cm)]

    _narr('Purpose and coverage.',
          f'This report presents a consolidated review of the barangay\'s peace-and-order, '
          f'resident, and household records for {period}. It is prepared from the official '
          f'ThreaSense database as of {now_pht} and covers <b>{total_i:,}</b> incident record(s) '
          f'and <b>{total_r:,}</b> resident profile(s).')

    if total_i:
        _narr('Incident profile.',
              f'Of the {total_i:,} incidents on record, <b>{active_i:,}</b> remain active '
              f'({open_i:,} open and {ongoing_i:,} ongoing), while <b>{settled_i:,}</b> have been '
              f'resolved or closed, a settlement rate of <b>{settlement_rate:.1f}%</b>. The most '
              f'frequently reported incident type is <b>{_esc(top_type)}</b> with {top_type_n:,} '
              f'record(s) ({top_type_pct:.1f}% of the total). <b>{_esc(top_zone)}</b> recorded the '
              f'highest incident concentration at {top_zone_n:,} case(s) ({top_zone_pct:.1f}%).')
    else:
        _narr('Incident profile.',
              'No incidents have been recorded in the system for the reporting period. The '
              'barangay remains at baseline monitoring level; this section will populate '
              'automatically once blotter entries are filed.')

    _narr('Resident registry.',
          f'The registry contains <b>{total_r:,}</b> resident profiles, of which '
          f'<b>{active_r:,}</b> are active and <b>{hh_count:,}</b> are household heads. '
          f'{new_res_m:,} new profile(s) were added this month. '
          + (f'{unassigned_purok:,} resident(s) still have no purok assignment and should be '
             f'updated to improve planning accuracy.' if unassigned_purok else
             'All resident profiles have a purok assignment.'))

    _narr('Threat outlook.',
          f'Based on <b>{len(recent):,}</b> incident(s) filed in the last 30 days, the '
          f'barangay-wide threat posture is <b><font color="{posture_color.hexval().replace("0x", "#")}">'
          f'{posture}</font></b>. {posture_note}', NAVY)

    if total_i and type_rank:
        story.append(Paragraph(
            f'<font color="#b45309"><b>KEY FINDING</b></font> &nbsp; <b>{_esc(top_type)}</b> is '
            f'the leading incident type ({top_type_n:,} of {total_i:,}, {top_type_pct:.1f}%).',
            body_s))
    if total_i and zone_rank:
        story.append(Paragraph(
            f'<font color="#be123c"><b>HOTSPOT</b></font> &nbsp; <b>{_esc(top_zone)}</b> has the '
            f'highest incident concentration with {top_zone_n:,} case(s) '
            f'({top_zone_pct:.1f}% of all incidents).', body_s))

    # ═══════════════════════════════════════════════════════════════════════
    # 2 - OBJECTIVES, SCOPE & METHODOLOGY
    # ═══════════════════════════════════════════════════════════════════════
    sec(2, 'OBJECTIVES, SCOPE &amp; METHODOLOGY')
    scope_rows = [
        ['Element', 'Description'],
        [Paragraph('<b>Objective</b>', cell_s),
         Paragraph('Provide the Punong Barangay and Barangay Council with an accurate, '
                   'evidence-based summary of peace-and-order conditions, case management '
                   'performance, and resident registry status for planning and oversight.', cell_s)],
        [Paragraph('<b>Scope</b>', cell_s),
         Paragraph(f'All {total_i:,} incident/blotter records, {total_r:,} resident profiles, and '
                   f'household relationships stored in ThreaSense. Trend and threat indicators '
                   f'cover January 01 to {today_pht}.', cell_s)],
        [Paragraph('<b>Data sources</b>', cell_s),
         Paragraph('ThreaSense database: incident blotter, resident registry, household links, '
                   'and the system audit trail. No external or manually adjusted figures are '
                   'used in this report.', cell_s)],
        [Paragraph('<b>Methodology</b>', cell_s),
         Paragraph('Records are aggregated by incident type, purok, severity, and status. A '
                   'weighted score (Critical = 4, High = 3, Medium = 2, Low = 1) is applied to '
                   'incidents filed in the last 30 days to produce purok threat levels. Findings '
                   'are reviewed against case status and registry completeness.', cell_s)],
        [Paragraph('<b>Limitations</b>', cell_s),
         Paragraph('Figures depend on the completeness and timeliness of data entry by barangay '
                   'personnel. Threat levels are rule-based indicators for prioritisation, not a '
                   'prediction of future crime.', cell_s)],
        [Paragraph('<b>Confidentiality</b>', cell_s),
         Paragraph('This report contains personal information and is intended solely for official '
                   'barangay use. Reproduction or distribution requires authority from the Punong '
                   'Barangay and must comply with RA 10173.', cell_s)],
    ]
    story.append(data_table(scope_rows, [3.4 * cm, 14.0 * cm]))
    story.append(Spacer(1, 0.2 * cm))

    # ═══════════════════════════════════════════════════════════════════════
    # 3 - RESIDENT STATISTICS
    # ═══════════════════════════════════════════════════════════════════════
    res_sum = [['Metric', 'Count'],
               ['Total Registered Residents', f'{total_r:,}'],
               ['Active Residents', f'{active_r:,}'],
               ['Inactive / Moved Out', f'{total_r - active_r:,}'],
               ['Household Heads', f'{hh_count:,}'],
               ['Family Members (assigned)', f'{sum(1 for r in all_res if r.household_head_id):,}'],
               ['New Registrations This Month', f'{new_res_m:,}']]
    if unassigned_purok:
        res_sum.append(['Residents Without Purok', f'{unassigned_purok:,}'])
    section_table((3, 'RESIDENT STATISTICS'),
                  'Overall resident registry summary:',
                  res_sum, [11.4 * cm, 6.0 * cm])

    purok_res = {}
    for r in all_res:
        pk = r.purok or 'Unassigned'
        purok_res[pk] = purok_res.get(pk, 0) + 1
    pr_rows = [['Purok', 'Total Residents', 'Active', 'Household Heads', '% of Total']]
    for pk in ZONES + (['Unassigned'] if purok_res.get('Unassigned') else []):
        cnt = purok_res.get(pk, 0)
        act = sum(1 for r in all_res if (r.purok or 'Unassigned') == pk and r.status == 'Active')
        hhs = sum(1 for r in all_res if (r.purok or 'Unassigned') == pk and r.is_household_head)
        pct = cnt / total_r * 100 if total_r else 0
        pr_rows.append([pk, f'{cnt:,}', f'{act:,}', f'{hhs:,}', f'{pct:.1f}%'])
    if total_r:
        story.append(Paragraph('Resident distribution by Purok:', body_s))
        story += [data_table(pr_rows, [3.6 * cm, 3.6 * cm, 3.0 * cm, 3.6 * cm, 3.6 * cm]),
                  Spacer(1, 0.35 * cm)]
    else:
        story.append(Paragraph('No resident profiles have been registered yet.', body_s))

    genders = {}
    for r in all_res:
        g = r.gender or 'Not stated'
        genders[g] = genders.get(g, 0) + 1
    if genders:
        gd_rows = [['Gender', 'Count', 'Percentage']]
        for g, cnt in sorted(genders.items(), key=lambda x: -x[1]):
            gd_rows.append([g, f'{cnt:,}', f'{cnt / total_r * 100:.1f}%' if total_r else '0%'])
        story += [data_table(gd_rows, [8.7 * cm, 4.35 * cm, 4.35 * cm]), Spacer(1, 0.2 * cm)]

    # ═══════════════════════════════════════════════════════════════════════
    # 4 - HOUSEHOLD OVERVIEW
    # ═══════════════════════════════════════════════════════════════════════
    sec(4, 'HOUSEHOLD OVERVIEW')
    heads_list = [r for r in all_res if r.is_household_head and r.status == 'Active']
    members_assigned = sum(1 for r in all_res if r.household_head_id)
    member_counts = Counter(r.household_head_id for r in all_res if r.household_head_id)
    head_ages = {h.id: (calc_age(h.birthday) if h.birthday else None) for h in heads_list}
    youth_heads = [h for h in heads_list
                   if head_ages[h.id] is not None and 15 <= head_ages[h.id] <= 25]
    hh_population = len(heads_list) + members_assigned
    avg_size = (hh_population / len(heads_list)) if heads_list else 0
    large_households = sum(1 for h in heads_list
                           if 1 + member_counts.get(h.id, 0) >= 5)

    hh_summary = [
        ['Household Indicator', 'Value'],
        ['Active household heads', f'{len(heads_list):,}'],
        ['Linked family members', f'{members_assigned:,}'],
        ['Total household population', f'{hh_population:,}'],
        ['Average household size', f'{avg_size:.1f}'],
        ['Family heads aged 15-25', f'{len(youth_heads):,}'],
        ['Households with 5 or more members', f'{large_households:,}'],
    ]
    story.append(data_table(hh_summary, [10.8 * cm, 6.6 * cm]))
    story.append(Spacer(1, 0.22 * cm))
    if heads_list:
        story.append(Paragraph(
            f'The registry lists <b>{len(heads_list):,}</b> active household head(s) covering '
            f'<b>{hh_population:,}</b> resident(s), an average household size of '
            f'<b>{avg_size:.1f}</b>. <b>{len(youth_heads):,}</b> household head(s) are aged '
            f'<b>15-25</b> (youth-headed households).', body_s))
    else:
        story.append(Paragraph(
            'No active household heads are registered yet. Household relationships will appear '
            'here once residents are linked in the registry.', body_s))
    story.append(Spacer(1, 0.24 * cm))

    hh_rows = [['Household Head', 'Purok', 'Age', 'Members', 'Civil Status']]
    for h in sorted(heads_list, key=lambda x: x.purok or ''):
        age = head_ages.get(h.id)
        hh_rows.append([_esc(h.full_name or 'Unnamed resident'), h.purok or 'Unassigned',
                        f'{age:,}' if age is not None else '-',
                        f'{member_counts.get(h.id, 0):,}', h.civil_status or 'Not stated'])
    if not heads_list:
        hh_rows.append(['No active household heads registered', '-', '-', '-', '-'])
    story += [data_table(hh_rows, [6.2 * cm, 3.0 * cm, 1.7 * cm, 2.4 * cm, 4.1 * cm]),
              Spacer(1, 0.15 * cm),
              Paragraph('<i>A household head is an active resident marked as such in the registry. '
                        'Members are linked through the household-head field; the head is not included '
                        'in the member count. Average household size includes the head.</i>', note_s)]

    # ═══════════════════════════════════════════════════════════════════════
    # 5 - INCIDENT TYPE ANALYSIS
    # ═══════════════════════════════════════════════════════════════════════
    rows = [['Rank', 'Incident Type', 'Count', '% of Total', 'Frequency Bar']]
    for rank, (itype, cnt) in enumerate(type_rank, 1):
        pct = cnt / total_i * 100 if total_i > 0 else 0
        rows.append([str(rank), _esc(itype), f'{cnt:,}', f'{pct:.1f}%', bar(pct, BLUE, 7.0 * cm)])
    if len(rows) > 1:
        t2 = data_table(rows, [1.3 * cm, 4.9 * cm, 1.8 * cm, 2.4 * cm, 7.0 * cm])
        t2.setStyle(TableStyle([('ALIGN', (0, 0), (0, -1), 'CENTER'),
                                ('ALIGN', (2, 0), (3, -1), 'CENTER')]))
        top3_n = sum(cnt for _, cnt in type_rank[:3])
        top3_pct = top3_n / total_i * 100 if total_i else 0
        story.append(KeepTogether(
            [Spacer(1, 0.30 * cm)] + sec_flow(5, 'INCIDENT TYPE ANALYSIS') +
            [t2, Paragraph(
                f'The three most reported types account for <b>{top3_n:,}</b> incident(s), or '
                f'<b>{top3_pct:.1f}%</b> of all recorded cases. Prevention activities should '
                f'prioritise these categories.', body_s)]))
    else:
        sec(5, 'INCIDENT TYPE ANALYSIS')
        story.append(Paragraph('No incidents recorded yet.', body_s))

    # ═══════════════════════════════════════════════════════════════════════
    # 6 - PUROK INCIDENT ANALYSIS
    # ═══════════════════════════════════════════════════════════════════════
    sec(6, 'PUROK INCIDENT ANALYSIS')
    zone_hex = {'CRITICAL': '#be123c', 'HIGH': '#e11d48', 'MEDIUM': '#b45309',
                'LOW': '#047857', 'CLEAR': '#2563eb'}
    zrows = [['Purok', 'Incidents', '% Share', 'Threat Level', 'Residents',
              'Incidents/Resident', 'Heat Bar']]
    zstyle = [('ALIGN', (1, 0), (5, -1), 'CENTER')]
    for z in ZONES:
        cnt = d['zone_counts'].get(z, 0)
        res_n = purok_res.get(z, 0)
        pct = cnt / total_i * 100 if total_i > 0 else 0
        lvl = ('CRITICAL' if pct >= 30 else 'HIGH' if pct >= 20 else
               'MEDIUM' if pct >= 10 else 'LOW' if pct > 0 else 'CLEAR')
        ratio = f'{cnt / res_n:.2f}' if res_n > 0 else '-'
        zrows.append([z, f'{cnt:,}', f'{pct:.1f}%',
                      Paragraph(f'<b><font color="{zone_hex[lvl]}">{lvl}</font></b>', cell_s),
                      f'{res_n:,}', ratio, bar(pct, colors.HexColor(zone_hex[lvl]), 3.2 * cm)])
    zt = data_table(zrows, [2.5 * cm, 2.0 * cm, 1.9 * cm, 2.5 * cm, 2.0 * cm, 2.5 * cm, 4.0 * cm])
    zt.setStyle(TableStyle(zstyle))
    story += [zt, Spacer(1, 0.2 * cm)]
    if total_i and zone_rank:
        story.append(Paragraph(
            f'<b>{_esc(top_zone)}</b> accounts for {top_zone_n:,} of {total_i:,} incidents '
            f'({top_zone_pct:.1f}%). Puroks tagged CLEAR have no recorded incidents for the '
            f'period and should remain under routine monitoring.', body_s))
    else:
        story.append(Paragraph('No incidents recorded yet; all puroks are at baseline.', body_s))

    # ═══════════════════════════════════════════════════════════════════════
    # 7 - SEVERITY BREAKDOWN
    # ═══════════════════════════════════════════════════════════════════════
    sc_map = {'Critical': ('#be123c', '#fff1f2'), 'High': ('#e11d48', '#fff7ed'),
              'Medium': ('#b45309', '#fffbeb'), 'Low': ('#047857', '#ecfdf5')}
    srows = [['Severity', 'Count', '% of Total', 'Risk Bar']]
    sstyle = [('ALIGN', (1, 0), (2, -1), 'CENTER')]
    for i, s in enumerate(['Critical', 'High', 'Medium', 'Low'], 1):
        cnt = d['sev_counts'].get(s, 0)
        pct = cnt / total_i * 100 if total_i > 0 else 0
        srows.append([Paragraph(f'<b><font color="{sc_map[s][0]}">{s}</font></b>', cell_s),
                      f'{cnt:,}', f'{pct:.1f}%',
                      bar(pct, colors.HexColor(sc_map[s][0]), 8.4 * cm)])
        sstyle.append(('BACKGROUND', (0, i), (-1, i), colors.HexColor(sc_map[s][1])))
    st = data_table(srows, [3.0 * cm, 2.6 * cm, 2.8 * cm, 9.0 * cm])
    st.setStyle(TableStyle(sstyle))
    story.append(KeepTogether([Spacer(1, 0.30 * cm)] + sec_flow(7, 'SEVERITY LEVEL BREAKDOWN')
                              + [st, Spacer(1, 0.2 * cm),
                                 Paragraph('Critical and High cases should be prioritised for '
                                           'immediate response, case conference, and referral to '
                                           'the appropriate authority.', body_s)]))

    # ═══════════════════════════════════════════════════════════════════════
    # 8 - CASE STATUS OVERVIEW
    # ═══════════════════════════════════════════════════════════════════════
    stat_colors = {'Open': '#2563eb', 'Ongoing': '#b45309', 'Resolved': '#047857', 'Closed': '#64748b'}
    stat_rows = [['Status', 'Count', '% of Total', 'Status Bar']]
    for s in ['Open', 'Ongoing', 'Resolved', 'Closed']:
        cnt = d['status_counts'].get(s, 0)
        pct = cnt / total_i * 100 if total_i > 0 else 0
        stat_rows.append([Paragraph(f'<b><font color="{stat_colors[s]}">{s}</font></b>', cell_s),
                          f'{cnt:,}', f'{pct:.1f}%',
                          bar(pct, colors.HexColor(stat_colors[s]), 8.4 * cm)])
    st2 = data_table(stat_rows, [3.0 * cm, 2.6 * cm, 2.8 * cm, 9.0 * cm])
    st2.setStyle(TableStyle([('ALIGN', (1, 0), (2, -1), 'CENTER')]))
    if total_i:
        status_note = Paragraph(
            f'The barangay has settled <b>{settled_i:,}</b> of <b>{total_i:,}</b> cases '
            f'(<b>{settlement_rate:.1f}%</b>). <b>{active_i:,}</b> case(s) remain active and '
            f'should be reviewed at the next case conference.', body_s)
    else:
        status_note = Paragraph('No cases have been recorded yet.', body_s)
    story.append(KeepTogether(
        [Spacer(1, 0.30 * cm)] + sec_flow(8, 'CASE STATUS OVERVIEW') +
        [st2, Spacer(1, 0.2 * cm), status_note]))

    # ═══════════════════════════════════════════════════════════════════════
    # 9 - THREAT ASSESSMENT & FORECAST
    # ═══════════════════════════════════════════════════════════════════════
    sec(9, 'THREAT ASSESSMENT &amp; FORECAST')
    story.append(Paragraph(
        'The first table applies a weighted incident score to records filed in the last '
        '30 days. It is an automated prioritisation aid based on frequency and severity. '
        'The second table is a machine-learning outlook trained locally on the barangay\'s '
        'own monthly history; both are decision aids, not a prediction of any specific '
        'future crime.', body_s))
    f_rows = [['Purok', 'Incidents (30d)', 'Weighted Score', 'Threat Level', 'Recommendation']]
    f_style = [('ALIGN', (1, 0), (2, -1), 'CENTER')]
    for z in ZONES:
        zone_r = [inc for inc in recent if inc.zone == z]
        cnt30 = len(zone_r)
        score = sum(sev_w.get(inc.severity or 'Low', 1) for inc in zone_r)
        lvl, hexc, rec = _level(cnt30, score)
        f_rows.append([z, f'{cnt30:,}', f'{score:,}',
                       Paragraph(f'<b><font color="{hexc.hexval().replace("0x", "#")}">{lvl}</font></b>',
                                 cell_s),
                       Paragraph(rec, cell_s)])
    ft = data_table(f_rows, [2.6 * cm, 2.4 * cm, 2.4 * cm, 2.4 * cm, 7.6 * cm])
    ft.setStyle(TableStyle(f_style))
    story += [ft, Spacer(1, 0.25 * cm)]

    posture_box = Table([[Paragraph(
        f'<b>BARANGAY-WIDE POSTURE: <font color="{posture_color.hexval().replace("0x", "#")}">'
        f'{posture}</font></b><br/>{posture_note}', cell_s)]], colWidths=[17.4 * cm])
    posture_box.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), CANVAS),
        ('BOX', (0, 0), (-1, -1), 0.5, LINE),
        ('LINEBEFORE', (0, 0), (0, 0), 3.0, posture_color),
        ('LEFTPADDING', (0, 0), (-1, -1), 10), ('RIGHTPADDING', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 9), ('BOTTOMPADDING', (0, 0), (-1, -1), 9),
    ]))
    story += [posture_box, Spacer(1, 0.15 * cm),
              Paragraph('<i>Weighted score: Critical = 4, High = 3, Medium = 2, Low = 1. '
                        'Levels: CRITICAL (score 12+ or 5+ incidents), HIGH (7+ or 3+), '
                        'MODERATE (3+ or 1+), LOW (none).</i>', note_s)]

    # 9b - Machine-learning outlook (offline).
    ml = ml_threat_forecast()
    if ml.get('available'):
        ml_intro = Paragraph(
            f'<b>Forecast month: {_esc(ml["target_month_label"])}.</b> '
            f'A {_esc(ml["model_name"].lower())} was trained in-process on '
            f'{ml["trained_rows"]:,} purok-month records covering '
            f'{ml["history_months"]} complete month(s) through '
            f'{_esc(ml["data_cutoff_label"])}. The rolling backtest '
            f'mean absolute error was {ml["mae_count"]:.2f} incident(s) and '
            f'{ml["mae_score"]:.2f} weighted-score point(s) per purok-month. '
            f'The best simple baseline was {_esc(ml["baseline"] or "n/a")} '
            f'(MAE {ml["baseline_mae_count"]:.2f} incident(s)); model skill '
            f'was <b>{ml["skill_score"]:.2f}</b>, giving '
            f'<b>{_esc(ml["confidence"])}</b> confidence.', body_s)
        trend_label = {'up': 'Rising', 'down': 'Falling', 'flat': 'Steady'}
        ml_rows = [['Purok', 'Predicted Incidents', '80% Range', 'Predicted Score', 'Level', 'Direction']]
        ml_style = [('ALIGN', (1, 0), (2, -1), 'CENTER')]
        for zone_forecast in ml['zones']:
            lvl, hexc, _rec = _level(zone_forecast['predicted_count'],
                                     zone_forecast['predicted_score'])
            ml_rows.append([
                zone_forecast['zone'],
                f'{zone_forecast["predicted_count"]:,}',
                f'{zone_forecast["count_low"]}–{zone_forecast["count_high"]}',
                f'{zone_forecast["predicted_score"]:.1f}',
                Paragraph(f'<b><font color="{hexc.hexval().replace("0x", "#")}">{lvl}</font></b>',
                          cell_s),
                trend_label.get(zone_forecast['trend'], 'Steady'),
            ])
        ml_table = data_table(ml_rows, [3.3 * cm, 3.2 * cm, 2.7 * cm, 3.0 * cm, 2.7 * cm, 2.5 * cm])
        ml_table.setStyle(TableStyle(ml_style))
        story += [KeepTogether([Spacer(1, 0.35 * cm), ml_intro,
                                Spacer(1, 0.18 * cm), ml_table]),
                  Spacer(1, 0.15 * cm),
                  Paragraph(
                      f'<i>Barangay-wide outlook: <b>{_esc(ml["barangay_level"])}</b> '
                      f'(the highest predicted purok level), with '
                      f'{ml["total_predicted_count"]:,} incident(s) expected across all puroks. '
                      f'Ranges are empirical 80% intervals from backtest residuals. '
                      f'Model limitations: the training history is short, so forecasts are '
                      f'indicative only and should be reviewed alongside field intelligence. '
                      f'No personal data is used and nothing leaves this computer.</i>', note_s)]
        if not ml.get('reliable'):
            story.append(Paragraph(
                f'<b>Advisory:</b> {_esc(ml.get("warning") or "The learned "
                                             "model is not reliable enough "
                                             "for operational decisions.")} '
                f'Treat this outlook as a reference only and rely on the '
                f'rule-based assessment and field reports for decisions.',
                note_s))
    else:
        story.append(Paragraph(
            '<i>A machine-learning outlook is not shown. '
            f'{_esc(ml.get("reason") or "The local history is not yet sufficient.")} '
            'The rule-based assessment above remains the active indicator.</i>', note_s))

    # ═══════════════════════════════════════════════════════════════════════
    # 10 - MONTHLY INCIDENT TREND
    # ═══════════════════════════════════════════════════════════════════════
    sec(10, 'MONTHLY INCIDENT TREND')
    peak_idx = monthly.index(max(monthly)) if any(monthly) else 0
    mlabels = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
               'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
    peak_label = mlabels[peak_idx] if any(monthly) else '-'
    story += [monthly_chart(monthly), Spacer(1, 0.25 * cm)]
    if any(monthly):
        story.append(Paragraph(
            f'Peak month: <b>{peak_label}</b> with <b>{max(monthly):,}</b> incident(s) recorded. '
            f'Monthly counts are based on the date reported and converted to Philippine time '
            f'(GMT+8).', body_s))
    else:
        story.append(Paragraph(
            f'No incidents have been recorded for calendar year {year}.', body_s))

    # ═══════════════════════════════════════════════════════════════════════
    # 11 - FINDINGS & RECOMMENDATIONS
    # ═══════════════════════════════════════════════════════════════════════
    findings_intro = Paragraph(
        'Findings are drawn from the records summarised in this report. Recommendations are '
        'proposed for review and approval by the Punong Barangay and Barangay Council.', body_s)

    finding_rows = [['No.', 'Area', 'Observation', 'Risk / Implication']]
    findings = []
    findings.append((
        'Incident volume',
        (f'{total_i:,} incident(s) are on file; {len(recent):,} were reported in the last 30 days.'
         if total_i else 'No incidents are on file for the reporting period.'),
        ('Sustained volume requires predictable patrol and response scheduling.'
         if len(recent) >= 5 else
         'Current volume is manageable under routine operations.')
    ))
    findings.append((
        'Case resolution',
        (f'{settled_i:,} of {total_i:,} case(s) are resolved or closed ({settlement_rate:.1f}%); '
         f'{active_i:,} remain active.' if total_i else 'No cases require resolution.'),
        ('A growing active caseload can delay victim support and weaken community trust.'
         if active_i else 'Case management is current.')
    ))
    if total_i:
        findings.append((
            'Incident concentration',
            f'{_esc(top_zone)} accounts for {top_zone_n:,} case(s), or {top_zone_pct:.1f}% of the total.',
            'Concentrated incidents justify targeted patrols and community engagement in this purok.'
        ))
        findings.append((
            'Severity profile',
            f'{critical_i:,} critical and {high_i:,} high-severity incident(s) were recorded.',
            ('Critical and high cases require immediate review and coordinated response.'
             if (critical_i + high_i) else 'No critical or high-severity cases are outstanding.')
        ))
    findings.append((
        'Resident registry',
        f'{total_r:,} resident profile(s) and {hh_count:,} household head(s) are registered; '
        f'{unassigned_purok:,} resident(s) have no purok assignment.',
        ('Incomplete purok data limits household-level planning and service delivery.'
         if unassigned_purok else 'Registry coverage supports household-level planning.')
    ))
    findings.append((
        'Data quality',
        (f'{unassigned_inc:,} incident(s) have no purok tag; '
         f'{sum(1 for i in all_inc if not i.severity):,} have no severity rating.'
         if (unassigned_inc or any(not i.severity for i in all_inc)) else
         'All incident records have a purok tag and severity rating.'),
        ('Missing fields reduce the accuracy of hotspot and threat analysis.'
         if (unassigned_inc or any(not i.severity for i in all_inc)) else
         'Record completeness supports reliable analysis.')
    ))
    for idx, (area, obs, risk) in enumerate(findings, 1):
        finding_rows.append([str(idx), Paragraph(f'<b>{area}</b>', cell_s),
                             Paragraph(obs, cell_s), Paragraph(risk, cell_s)])
    story.append(KeepTogether(
        [Spacer(1, 0.30 * cm)] + sec_flow(11, 'FINDINGS &amp; RECOMMENDATIONS') +
        [findings_intro,
         data_table(finding_rows, [1.2 * cm, 3.2 * cm, 8.2 * cm, 4.8 * cm])]))
    story.append(Spacer(1, 0.35 * cm))

    story.append(Paragraph('Recommended actions', h2_s))
    rec_rows = [['Priority', 'Recommendation', 'Responsible Unit', 'Target Timeline']]
    priority_hex = {'HIGH': '#be123c', 'MEDIUM': '#b45309', 'LOW': '#047857'}

    def _rec(priority, text, unit, timeline):
        rec_rows.append([
            Paragraph(f'<b><font color="{priority_hex[priority]}">{priority}</font></b>', cell_s),
            Paragraph(text, cell_s), Paragraph(unit, cell_s), Paragraph(timeline, cell_s)
        ])

    if total_i and zone_rank:
        _rec('HIGH', f'Maintain heightened patrol visibility and community engagement in '
                     f'{_esc(top_zone)}, the purok with the highest incident concentration.',
             'Barangay Peacekeeping / Tanod', 'Immediate (0-30 days)')
    if active_i:
        _rec('HIGH', f'Review and update the status of the {active_i:,} active case(s); schedule '
                     f'a case conference for critical and high-severity incidents.',
             'Barangay Secretary / Desk Officer', 'Within 30 days')
    if total_i and type_rank:
        _rec('MEDIUM', f'Sustain prevention and information activities for {_esc(top_type)}, the '
                       f'most reported incident type, in coordination with the BCPC.',
             'Barangay Council / BCPC', 'Next 90 days')
    if unassigned_purok or unassigned_inc:
        _rec('MEDIUM', 'Complete missing purok and severity fields in the resident and incident '
                       'records to improve hotspot and household analysis.',
             'Barangay Secretary / Data Custodian', 'Within 60 days')
    _rec('LOW', 'Continue monthly reporting, audit-log review, and backup verification to sustain '
                'records integrity and accountability.',
         'Punong Barangay / System Administrator', 'Monthly')

    story.append(data_table(rec_rows, [2.0 * cm, 8.2 * cm, 4.2 * cm, 3.0 * cm]))
    story.append(Spacer(1, 0.2 * cm))

    # ═══════════════════════════════════════════════════════════════════════
    # 12 - BLOTTER RECORD OVERVIEW
    # ═══════════════════════════════════════════════════════════════════════
    priority_cases = [i for i in all_inc
                      if (i.severity or '') in ('Medium', 'High', 'Critical')]
    priority_open = sum(1 for i in priority_cases
                        if (i.status or '') in ('Open', 'Ongoing'))
    local_sev = Counter((i.severity or 'Unspecified') for i in all_inc)

    blotter_block = [Spacer(1, 0.30 * cm)] + sec_flow(12, 'BLOTTER RECORD OVERVIEW')
    if total_i:
        blotter_block.append(Paragraph(
            f'This overview summarises all <b>{total_i:,}</b> recorded incident(s) and details the '
            f'<b>{len(priority_cases):,}</b> case(s) rated <b>Medium to Critical</b>, which require '
            f'priority monitoring and follow-up. Low-severity cases are counted below and remain '
            f'available in the incident CSV export.', body_s))
        blotter_block.append(Spacer(1, 0.22 * cm))

        sev_rows = [['Severity', 'Cases', '% of Total', 'Open / Ongoing', 'Resolved / Closed']]
        sev_table_style = [
            ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
            ('FONTSIZE', (0, 1), (-1, -1), 7.4),
        ]
        sev_meta = [
            ('Critical', '#be123c', '#fff1f2'),
            ('High', '#e11d48', '#fff7ed'),
            ('Medium', '#b45309', '#fffbeb'),
            ('Low', '#047857', '#f0fdf4'),
            ('Unspecified', '#334155', '#f8fafc'),
        ]
        for sev, sev_hex, sev_bg in sev_meta:
            cnt = local_sev.get(sev, 0)
            if not cnt:
                continue
            open_n = sum(1 for i in all_inc
                         if (i.severity or 'Unspecified') == sev
                         and (i.status or '') in ('Open', 'Ongoing'))
            pct = (cnt / total_i * 100) if total_i else 0
            sev_rows.append([
                Paragraph(f'<font color="{sev_hex}"><b>{_esc(sev)}</b></font>', cell_s),
                f'{cnt:,}', f'{pct:.1f}%', f'{open_n:,}', f'{cnt - open_n:,}',
            ])
            last = len(sev_rows) - 1
            sev_table_style.append(('BACKGROUND', (0, last), (-1, last), colors.HexColor(sev_bg)))
        sev_table = data_table(sev_rows, [3.4 * cm, 2.2 * cm, 2.8 * cm, 3.9 * cm, 5.1 * cm])
        sev_table.setStyle(TableStyle(sev_table_style))
        blotter_block.append(sev_table)
        blotter_block.append(Spacer(1, 0.2 * cm))
        if priority_cases:
            blotter_block.append(Paragraph(
                f'Of the <b>{len(priority_cases):,}</b> priority case(s), <b>{priority_open:,}</b> remain '
                f'open or ongoing and <b>{len(priority_cases) - priority_open:,}</b> are resolved or '
                f'closed.', body_s))
        else:
            blotter_block.append(Paragraph(
                'No incident has been rated Medium, High, or Critical for this period.', body_s))
        blotter_block.append(Spacer(1, 0.26 * cm))
    else:
        blotter_block.append(Paragraph('No incidents have been recorded yet.', body_s))

    story.append(KeepTogether(blotter_block))

    inc_rows = [['Blotter No.', 'Type', 'Purok', 'Severity', 'Status', 'Date Reported', 'Complainant']]
    row_stl = [('ALIGN', (3, 0), (4, -1), 'CENTER'), ('FONTSIZE', (0, 1), (-1, -1), 7.0)]
    for idx, inc in enumerate(priority_cases, 1):
        sev = inc.severity or 'Unspecified'
        if inc.severity == 'Critical':
            row_stl.append(('BACKGROUND', (0, idx), (-1, idx), colors.HexColor('#fff1f2')))
            sev_color = '#be123c'
        elif inc.severity == 'High':
            row_stl.append(('BACKGROUND', (0, idx), (-1, idx), colors.HexColor('#fff7ed')))
            sev_color = '#e11d48'
        else:
            row_stl.append(('BACKGROUND', (0, idx), (-1, idx), colors.HexColor('#fffbeb')))
            sev_color = '#b45309'
        complainant = (inc.complainant or 'Anonymous')[:28]
        complainant_cell = _esc(complainant)
        contact = (inc.complainant_contact or '').strip()
        if contact:
            complainant_cell += f'<br/><font size="6">{_esc(contact[:24])}</font>'
        inc_rows.append([
            inc.blotter_no or '-',
            Paragraph(_esc(inc.incident_type or 'Unspecified'), cell_s),
            inc.zone or 'Unassigned',
            Paragraph(f'<font color="{sev_color}">{_esc(sev)}</font>', cell_s),
            inc.status or '-',
            inc.created_at.strftime('%b %d, %Y') if inc.created_at else '-',
            Paragraph(complainant_cell, cell_s),
        ])
    if priority_cases:
        story.append(Paragraph('<b>Priority cases: Medium to Critical (newest first)</b>', small_s))
        story.append(Spacer(1, 0.12 * cm))
        ft2 = data_table(inc_rows, [2.7 * cm, 3.0 * cm, 2.0 * cm, 1.9 * cm, 1.9 * cm, 2.3 * cm, 3.6 * cm])
        ft2.setStyle(TableStyle(row_stl))
        story.append(ft2)

    # ═══════════════════════════════════════════════════════════════════════
    # 13 - CERTIFICATION & SIGN-OFF
    # ═══════════════════════════════════════════════════════════════════════
    signoff_block = [Spacer(1, 0.30 * cm)] + sec_flow(13, 'CERTIFICATION &amp; SIGN-OFF')
    signoff_block.append(Paragraph(
        'I certify that the foregoing report is a true and accurate summary of the records '
        'maintained in the ThreaSense system as of the date of generation. This report is '
        'submitted for the information and appropriate action of the Punong Barangay and the '
        'Barangay Council.', body_s))
    signoff_block.append(Spacer(1, 0.40 * cm))

    # Sign-off hierarchy: Barangay Captain (approves) → Barangay Secretary
    # (attests) → Barangay Police Head (prepares). Only the signed-in user's
    # matching role slot is pre-filled; the other lines stay blank for signing.
    captain_name   = prepared_name if role_raw == 'captain' else ''
    secretary_name = prepared_name if role_raw == 'secretary' else ''
    police_name    = prepared_name if role_raw in ('police', 'police_head', 'policehead') else ''
    captain_date   = today_pht if captain_name else 'Date: __________________'
    secretary_date = today_pht if secretary_name else 'Date: __________________'
    police_date    = today_pht if police_name else 'Date: __________________'

    sig_table = Table([
        [Paragraph('APPROVED BY', sig_head_s), '',
         Paragraph('ATTESTED BY', sig_head_s), '',
         Paragraph('PREPARED BY', sig_head_s)],
        ['', '', '', '', ''],
        [Paragraph(f'<b>{_esc(captain_name)}</b>', sig_name_s), '',
         Paragraph(f'<b>{_esc(secretary_name)}</b>', sig_name_s), '',
         Paragraph(f'<b>{_esc(police_name)}</b>', sig_name_s)],
        [Paragraph('Barangay Captain', sig_role_s), '',
         Paragraph('Barangay Secretary', sig_role_s), '',
         Paragraph('Barangay Police Head', sig_role_s)],
        [Paragraph(captain_date, sig_date_s), '',
         Paragraph(secretary_date, sig_date_s), '',
         Paragraph(police_date, sig_date_s)],
    ], colWidths=[5.1 * cm, 1.05 * cm, 5.1 * cm, 1.05 * cm, 5.1 * cm],
        rowHeights=[0.65 * cm, 2.05 * cm, 0.62 * cm, 0.55 * cm, 0.55 * cm])
    sig_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, 0), 'BOTTOM'),
        ('VALIGN', (0, 2), (-1, -1), 'TOP'),
        ('ALIGN', (0, 0), (0, -1), 'CENTER'),
        ('ALIGN', (2, 0), (2, -1), 'CENTER'),
        ('ALIGN', (4, 0), (4, -1), 'CENTER'),
        ('LINEBELOW', (0, 1), (0, 1), 0.9, colors.HexColor('#94a3b8')),
        ('LINEBELOW', (2, 1), (2, 1), 0.9, colors.HexColor('#94a3b8')),
        ('LINEBELOW', (4, 1), (4, 1), 0.9, colors.HexColor('#94a3b8')),
        ('TOPPADDING', (0, 0), (-1, -1), 3), ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 8), ('RIGHTPADDING', (0, 0), (-1, -1), 8),
    ]))
    signoff_block += [sig_table, Spacer(1, 0.50 * cm)]
    signoff_block.append(Paragraph(
        f'<b>Document control.</b> Report No. {report_no} &nbsp;|&nbsp; Generated {now_pht} '
        f'(PHT / GMT+8) &nbsp;|&nbsp; Prepared using ThreaSense &nbsp;|&nbsp; '
        f'Classification: Confidential', note_s))
    story.append(KeepTogether(signoff_block))

    # ── END MARK ─────────────────────────────────────────────────────────────
    story += [Spacer(1, 0.45 * cm),
              HRFlowable(width='100%', thickness=0.6, color=LINE, spaceAfter=4),
              Paragraph('<i>End of report. Auto-generated by ThreaSense from live barangay '
                        'records.</i>', small_s)]

    # ── Two-pass canvas so the footer can show "Page X of Y" ─────────────────
    class NumberedCanvas(_pdf_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            _pdf_canvas.Canvas.__init__(self, *args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._draw_page_number(total_pages)
                _pdf_canvas.Canvas.showPage(self)
            _pdf_canvas.Canvas.save(self)

        def _draw_page_number(self, total_pages):
            if self._pageNumber == 1:
                return
            self.saveState()
            self.setFont(FONT, 6.8)
            self.setFillColor(SLATE)
            self.drawRightString(A4[0] - 1.8 * cm, 0.85 * cm,
                                 f'Page {self._pageNumber} of {total_pages}')
            self.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        rightMargin=1.8 * cm, leftMargin=1.8 * cm,
        topMargin=1.8 * cm, bottomMargin=1.8 * cm,
        title='Comprehensive Barangay Report',
        author=prepared_name,
        subject=f'Incident, resident, and household report for {period}',
        creator='ThreaSense',
    )
    doc.build(story, onFirstPage=_decorate, onLaterPages=_decorate,
              canvasmaker=NumberedCanvas)
    buf.seek(0)
    log_action('GENERATE_PDF', 'Reports', f'Comprehensive PDF report generated ({report_no})')

    filename = f"ThreaSense_Report_{format_ph_time(now_utc, '%Y%m%d_%H%M')}.pdf"
    resp = make_response(buf.read())
    resp.headers['Content-Type'] = 'application/pdf'
    resp.headers['Content-Disposition'] = f'attachment; filename={filename}'
    resp.headers['Cache-Control'] = 'no-store'
    return resp

# ── AUDIT ─────────────────────────────────────────────────────────────────────

@app.route('/audit')
@login_required
@role_required('captain')
def audit():
    return render_template('audit.html', logs=AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(200).all())

# ── USERS ─────────────────────────────────────────────────────────────────────

@app.route('/users')
@login_required
@role_required('captain')
def users():
    return render_template('users.html', users=User.query.filter_by(is_active=True).all())

@app.route('/users/add', methods=['GET','POST'])
@login_required
@role_required('captain')
def add_user():
    if request.method == 'POST':
        # Security gate: verify captain's own password
        captain = db.session.get(User, session['user_id'])
        if not check_password_hash(captain.password, request.form.get('confirm_password', '')):
            flash('Authentication failed — your password was incorrect. No changes saved.', 'danger')
            return render_template('user_form.html', form_data=request.form)

        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''
        role     = (request.form.get('role') or '').strip()
        full_name = (request.form.get('full_name') or '').strip()

        if not username:
            flash('Username is required.', 'danger')
            return render_template('user_form.html', form_data=request.form)
        if role not in ROLES:
            flash('Invalid role. Choose Captain or Secretary.', 'danger')
            return render_template('user_form.html', form_data=request.form)
        pwd_error = password_policy_error(password)
        if pwd_error:
            flash(pwd_error, 'danger')
            return render_template('user_form.html', form_data=request.form)

        existing = User.query.filter_by(username=username).first()
        if existing:
            flash('Username already exists.', 'danger')
            return render_template('user_form.html', form_data=request.form)
        u = User(username=username, password=generate_password_hash(password),
                 role=role, full_name=full_name or None)
        db.session.add(u); db.session.commit()
        log_action('ADD_USER', 'Users', f'Created account for {u.username} ({u.role}) — "{u.full_name}"')
        flash(f'User "{u.full_name or u.username}" created successfully!', 'success')
        return redirect(url_for('users'))
    return render_template('user_form.html', form_data=None)

@app.route('/users/edit/<token>', methods=['GET','POST'])
@login_required
@role_required('captain')
def edit_user(token):
    uid = dec_id(token)
    if uid is None:
        abort(404)
    u = User.query.get_or_404(uid)
    if request.method == 'POST':
        # Security gate: verify captain's own password before any change
        captain = db.session.get(User, session['user_id'])
        if not check_password_hash(captain.password, request.form.get('confirm_password', '')):
            flash('Authentication failed — your password was incorrect. No changes saved.', 'danger')
            return render_template('user_edit.html', u=u)

        old_username  = u.username
        new_username  = (request.form.get('username') or '').strip()
        new_full_name = (request.form.get('full_name') or '').strip()
        new_role      = (request.form.get('role') or u.role).strip()
        new_password  = (request.form.get('new_password') or '').strip()

        if not new_username:
            flash('Username is required.', 'danger')
            return render_template('user_edit.html', u=u)
        if new_role not in ROLES:
            flash('Invalid role. Choose Captain or Secretary.', 'danger')
            return render_template('user_edit.html', u=u)

        pwd_error = password_policy_error(new_password) if new_password else None
        if pwd_error:
            flash(pwd_error, 'danger')
            return render_template('user_edit.html', u=u)

        # Do not allow the last active Captain to be demoted: that would leave
        # the barangay unable to manage accounts or view the audit trail.
        if (u.role == 'captain' and new_role != 'captain' and u.is_active
                and active_captain_count(exclude_id=u.id) == 0):
            flash('At least one active Captain account is required. '
                  'Create or promote another Captain before changing this role.', 'danger')
            return render_template('user_edit.html', u=u), 400

        # Username uniqueness check
        if new_username and new_username != u.username:
            clash = User.query.filter_by(username=new_username).first()
            if clash:
                flash('That username is already taken.', 'danger')
                return render_template('user_edit.html', u=u)
            u.username = new_username

        u.full_name = new_full_name or None
        u.role      = new_role

        if new_password:
            u.password = generate_password_hash(new_password)
            # Invalidate every existing session for this account, including
            # any other browser still signed in with the old password.
            u.auth_version = (u.auth_version or 0) + 1

        db.session.commit()

        # Keep session in sync if captain edited themselves
        if u.id == session['user_id']:
            session['username']  = u.username
            session['full_name'] = u.full_name
            session['role']      = u.role
            session['auth_version'] = u.auth_version

        pwd_note = ', password changed' if new_password else ''
        log_action('EDIT_USER', 'Users',
                   f'Updated "{old_username}" → username: {u.username} | name: "{u.full_name}" | role: {u.role}{pwd_note}')
        flash(f'Account for "{u.full_name or u.username}" updated successfully!', 'success')
        return redirect(url_for('users'))

    return render_template('user_edit.html', u=u)

@app.route('/users/deactivate/<token>', methods=['POST'])
@login_required
@role_required('captain')
def deactivate_user(token):
    uid = dec_id(token)
    if uid is None:
        abort(404)
    if uid == session['user_id']:
        flash('You cannot deactivate your own account.', 'danger')
        return redirect(url_for('users'))
    captain = db.session.get(User, session['user_id'])
    if not check_password_hash(captain.password, request.form.get('confirm_password', '')):
        flash('Authentication failed — your password was incorrect. User was NOT deactivated.', 'danger')
        return redirect(url_for('users'))
    u = User.query.get_or_404(uid)
    if u.role == 'captain' and u.is_active and active_captain_count(exclude_id=u.id) == 0:
        flash('At least one active Captain account is required. '
              'Promote another Captain before deactivating this account.', 'danger')
        return redirect(url_for('users'))
    u.is_active = False
    u.auth_version = (u.auth_version or 0) + 1
    db.session.commit()
    log_action('DEACTIVATE_USER', 'Users', f'Deactivated account "{u.username}" ({u.full_name})')
    flash(f'Account for "{u.full_name or u.username}" has been deactivated.', 'warning')
    return redirect(url_for('users'))

# ── INIT ──────────────────────────────────────────────────────────────────────


# ── Residents ─────────────────────────────────────────────────────────────────
@app.route('/residents')
@login_required
def residents():
    from sqlalchemy import func

    q             = (request.args.get('q') or '').strip()
    purok_filter  = request.args.get('purok', '')
    status_filter = request.args.get('status', '')
    page          = request.args.get('page', type=int) or 1

    # KPI stats straight from SQL instead of loading the whole registry.
    total        = db.session.query(func.count(Resident.id)).scalar() or 0
    active_count = db.session.query(func.count(Resident.id)).filter(Resident.status == 'Active').scalar() or 0
    households   = db.session.query(func.count(Resident.id)).filter(Resident.is_household_head.is_(True)).scalar() or 0
    now          = datetime.now(PH_TZ)
    month_start, month_end = ph_month_bounds_utc(now.year, now.month)
    new_month    = db.session.query(func.count(Resident.id)).filter(
        Resident.created_at >= month_start,
        Resident.created_at < month_end).scalar() or 0
    puroks       = sorted({p for (p,) in db.session.query(Resident.purok).distinct().all() if p})

    qry = Resident.query
    if purok_filter:  qry = qry.filter_by(purok=purok_filter)
    if status_filter: qry = qry.filter_by(status=status_filter)

    if q:
        # Name/contact are encrypted, so match after decryption; the SQL filters
        # above still bound how many rows are read.
        needle = q.lower()
        matches = [
            r for r in qry.order_by(Resident.created_at.desc()).all()
            if needle in (r.full_name or '').lower()
            or needle in (r.contact or '').lower()
            or needle in (r.purok or '').lower()
        ]
        rows, shown_total, page, pages = paginate_list(matches, page)
    else:
        rows, shown_total, page, pages = paginate_query(
            qry, page, order_by=Resident.created_at.desc())

    return render_template('residents.html', residents=rows, puroks=puroks,
        q=q, purok_filter=purok_filter, status_filter=status_filter,
        total=total, shown_total=shown_total, page=page, pages=pages,
        active_count=active_count, households=households, new_month=new_month)


def resident_form_data(resident=None, form=None):
    """Values for the resident form: entered POST data, else the stored record."""
    def value(key, fallback=''):
        if form is not None:
            return form.get(key, fallback)
        if resident is None:
            return fallback
        raw = getattr(resident, key, fallback)
        return fallback if raw in (None, '') else raw

    if form is not None:
        birthday = form.get('birthday', '')
        is_head = form.get('is_household_head', 'no')
        head_token = form.get('household_head_id', '')
    else:
        birthday = resident.birthday.strftime('%Y-%m-%d') if resident and resident.birthday else ''
        is_head = 'yes' if resident and resident.is_household_head else 'no'
        head_token = enc_id(resident.household_head_id) if resident and resident.household_head_id else ''

    head_id = dec_id(head_token) if head_token else None
    selected = db.session.get(Resident, head_id) if head_id else None
    return dict(
        full_name              = value('full_name'),
        birthday               = birthday,
        gender                 = value('gender'),
        civil_status           = value('civil_status'),
        contact                = value('contact'),
        address                = value('address'),
        purok                  = value('purok'),
        is_household_head      = is_head,
        household_head_token   = head_token,
        household_head_code    = selected.code if selected else '',
        household_head_name    = selected.display_name if selected else '',
        household_head_purok   = (selected.purok or '') if selected else '',
    )


@app.route('/residents/add', methods=['GET','POST'])
@login_required
def add_resident():
    if request.method == 'POST':
        if not (request.form.get('full_name') or '').strip():
            flash('Full name is required.', 'danger')
            return render_template('resident_form.html', resident=None,
                                   data=resident_form_data(form=request.form),
                                   heads=active_household_heads()), 400
        is_head = request.form.get('is_household_head') == 'yes'
        head, error = (None, None) if is_head else resolve_household_head(
            request.form.get('household_head_id'))
        if error:
            flash(error, 'danger')
            return render_template('resident_form.html', resident=None,
                                   data=resident_form_data(form=request.form),
                                   heads=active_household_heads()), 400

        bday_str = request.form.get('birthday','').strip()
        bday, bday_error = parse_birthday(bday_str)
        if bday_error:
            flash(bday_error, 'danger')
            return render_template('resident_form.html', resident=None,
                                   data=resident_form_data(form=request.form),
                                   heads=active_household_heads()), 400
        contact_error = validate_contact(request.form.get('contact'))
        if contact_error:
            flash(contact_error, 'danger')
            return render_template('resident_form.html', resident=None,
                                   data=resident_form_data(form=request.form),
                                   heads=active_household_heads()), 400
        r = Resident(
            full_name         = request.form.get('full_name','').strip(),
            birthday          = bday,
            gender            = request.form.get('gender',''),
            civil_status      = request.form.get('civil_status',''),
            contact           = request.form.get('contact','').strip(),
            address           = request.form.get('address','').strip(),
            purok             = request.form.get('purok',''),
            is_household_head = is_head,
            status            = 'Active',
            created_by        = session['user_id'],
            household_head_id = head.id if head else None,
        )
        db.session.add(r)
        db.session.commit()
        log_action('ADD_RESIDENT', 'Residents', f'Registered resident: {r.display_name} ({r.purok})')
        flash(f'Resident "{r.display_name}" registered successfully!', 'success')
        return redirect(url_for('residents'))
    return render_template('resident_form.html', resident=None,
                           data=resident_form_data(), heads=active_household_heads())


@app.route('/residents/edit/<token>', methods=['GET','POST'])
@login_required
def edit_resident(token):
    rid = dec_id(token)
    if rid is None:
        abort(404)
    r = Resident.query.get_or_404(rid)
    if request.method == 'POST':
        if not (request.form.get('full_name') or '').strip():
            flash('Full name is required.', 'danger')
            return render_template('resident_form.html', resident=r,
                                   data=resident_form_data(r, request.form),
                                   heads=active_household_heads()), 400
        is_head = request.form.get('is_household_head') == 'yes'

        # A head with members cannot be demoted in one step: those members would
        # be orphaned silently. Reassign them first.
        if r.is_household_head and not is_head:
            members = Resident.query.filter_by(household_head_id=r.id).count()
            if members:
                flash(f'{r.code} is still the household head of {members} resident(s). '
                      'Reassign or unassign those members before changing this.', 'danger')
                return render_template('resident_form.html', resident=r,
                                       data=resident_form_data(r, request.form),
                                       heads=active_household_heads()), 400

        head, error = (None, None) if is_head else resolve_household_head(
            request.form.get('household_head_id'), member=r)
        if error:
            flash(error, 'danger')
            return render_template('resident_form.html', resident=r,
                                   data=resident_form_data(r, request.form),
                                   heads=active_household_heads()), 400

        bday_str = request.form.get('birthday','').strip()
        bday, bday_error = parse_birthday(bday_str)
        if bday_error:
            flash(bday_error, 'danger')
            return render_template('resident_form.html', resident=r,
                                   data=resident_form_data(r, request.form),
                                   heads=active_household_heads()), 400
        contact_error = validate_contact(request.form.get('contact'))
        if contact_error:
            flash(contact_error, 'danger')
            return render_template('resident_form.html', resident=r,
                                   data=resident_form_data(r, request.form),
                                   heads=active_household_heads()), 400
        r.birthday          = bday
        r.full_name         = request.form.get('full_name','').strip()
        r.gender            = request.form.get('gender','')
        r.civil_status      = request.form.get('civil_status','')
        r.contact           = request.form.get('contact','').strip()
        r.address           = request.form.get('address','').strip()
        r.purok             = request.form.get('purok','')
        r.is_household_head = is_head
        r.household_head_id = head.id if head else None
        db.session.commit()
        log_action('EDIT_RESIDENT', 'Residents', f'Updated resident: {r.display_name} ({r.purok})')
        flash(f'Resident "{r.display_name}" updated successfully!', 'success')
        return redirect(url_for('view_resident_profile', token=enc_id(rid)))
    return render_template('resident_form.html', resident=r,
                           data=resident_form_data(r), heads=active_household_heads())



@app.route('/residents/view/<token>')
@login_required
def view_resident_profile(token):
    rid = dec_id(token)
    if rid is None:
        abort(404)
    r = Resident.query.get_or_404(rid)
    age = calc_age(r.birthday) if r.birthday else None
    # Find linked incidents (name match in complainant or respondent)
    name = (r.full_name or '').lower()
    all_inc = Incident.query.order_by(Incident.created_at.desc()).all()
    linked = [i for i in all_inc if
              name and (name in (i.complainant or '').lower() or
                        name in (i.respondent  or '').lower())]
    # Household data
    household_head    = db.session.get(Resident, r.household_head_id) if r.household_head_id else None
    household_members = Resident.query.filter_by(household_head_id=r.id).all() if r.is_household_head else []
    if r.is_household_head:
        household_size = 1 + len(household_members)
    elif household_head:
        household_size = 1 + Resident.query.filter_by(household_head_id=household_head.id).count()
    else:
        household_size = 1
    return render_template('resident_view.html', r=r, age=age, linked=linked,
                           household_head=household_head, household_members=household_members,
                           household_size=household_size)


@app.route('/residents/deactivate/<token>', methods=['POST'])
@login_required
@role_required('captain')
def deactivate_resident(token):
    rid = dec_id(token)
    if rid is None:
        abort(404)
    captain = db.session.get(User, session['user_id'])
    if not check_password_hash(captain.password, request.form.get('confirm_password', '')):
        flash('Authentication failed — password incorrect. Resident NOT deactivated.', 'danger')
        return redirect(url_for('view_resident_profile', token=enc_id(rid)))
    r = Resident.query.get_or_404(rid)
    members = Resident.query.filter_by(household_head_id=r.id, status='Active').count()
    if members:
        flash(f'{r.code} is still the household head of {members} active resident(s). '
              'Reassign, unassign, or deactivate those members before deactivating this resident.', 'danger')
        return redirect(url_for('view_resident_profile', token=enc_id(rid)))
    r.status = 'Inactive'
    db.session.commit()
    log_action('DEACTIVATE_RESIDENT', 'Residents', f'Deactivated resident: {r.full_name}')
    flash(f'Resident "{r.full_name}" has been deactivated.', 'warning')
    return redirect(url_for('residents'))


@app.route('/residents/export')
@login_required
def export_residents():
    import csv, io
    # full_name is encrypted with a random IV, so SQL ORDER BY would sort the
    # ciphertext. Sorting the decrypted values in Python is the only way to get
    # a genuinely alphabetical export.
    all_res = sorted(Resident.query.all(), key=lambda r: (r.full_name or '').casefold())
    output  = io.StringIO()
    writer  = csv.writer(output)
    writer.writerow(['Resident No.','Full Name','Birthday','Age','Gender','Civil Status',
                     'Purok','Address','Contact','Household Head','Head Resident No.','Status','Registered'])
    from datetime import date as ddate
    today = ddate.today()
    for r in all_res:
        age = (today.year - r.birthday.year -
               ((today.month, today.day) < (r.birthday.month, r.birthday.day))
               ) if r.birthday else ''
        head = db.session.get(Resident, r.household_head_id) if r.household_head_id else None
        writer.writerow([csv_cell(value) for value in [
            r.code,
            r.display_name,
            r.birthday.strftime('%Y-%m-%d') if r.birthday else '',
            age,
            r.gender       or '',
            r.civil_status or '',
            r.purok        or '',
            r.address      or '',
            r.contact      or '',
            'Yes' if r.is_household_head else 'No',
            head.code if head else '',
            r.status       or '',
            as_ph_time(r.created_at).strftime('%Y-%m-%d') if r.created_at else '',
        ]])
    from flask import make_response
    resp = make_response(output.getvalue())
    resp.headers['Content-Type']        = 'text/csv'
    resp.headers['Content-Disposition'] = 'attachment; filename=residents_export.csv'
    log_action('EXPORT_RESIDENTS', 'Residents', f'Exported {len(all_res)} resident records to CSV')
    return resp


# ── Incident Data Transfer Protocol (CSV) ──────────────────────────────────────
# Used to move blotter records from a disconnected installation (e.g. the
# Barangay Police sub-station) into the main office installation via USB,
# without requiring a LAN connection between the two computers.

INCIDENT_CSV_HEADERS = ['Blotter No','Incident Type','Complainant','Complainant Age',
                        'Complainant Address','Complainant Contact','Respondent','Respondent Age',
                        'Respondent Address','Location','Purok','Severity','Status','Responder',
                        'Description','Date Filed','Date Resolved']

@app.route('/incidents/export')
@login_required
def export_incidents():
    import csv
    all_inc = Incident.query.order_by(Incident.created_at.desc()).all()
    output  = io.StringIO()
    writer  = csv.writer(output)
    writer.writerow(INCIDENT_CSV_HEADERS)
    for inc in all_inc:
        writer.writerow([csv_cell(value) for value in [
            inc.blotter_no    or '',
            inc.incident_type or '',
            inc.complainant   or '',
            '' if inc.complainant_age is None else inc.complainant_age,
            inc.complainant_address or '',
            inc.complainant_contact or '',
            inc.respondent    or '',
            '' if inc.respondent_age is None else inc.respondent_age,
            inc.respondent_address or '',
            inc.location      or '',
            inc.zone          or '',
            inc.severity      or '',
            inc.status        or '',
            inc.responder     or '',
            inc.description   or '',
            inc.incident_date.strftime('%Y-%m-%d %H:%M') if inc.incident_date else '',
            inc.resolved_at.strftime('%Y-%m-%d %H:%M')   if inc.resolved_at  else '',
        ]])
    resp = make_response(output.getvalue())
    resp.headers['Content-Type']        = 'text/csv'
    resp.headers['Content-Disposition'] = 'attachment; filename=incidents_export.csv'
    log_action('EXPORT_INCIDENTS', 'Incidents', f'Exported {len(all_inc)} incident records to CSV')
    return resp


@app.route('/incidents/import', methods=['GET','POST'])
@login_required
@role_required('captain','secretary')
def import_incidents():
    import csv
    if request.method == 'POST':
        file = request.files.get('csv_file')
        if not file or file.filename == '':
            flash('Please choose a CSV file to import.', 'danger')
            return redirect(url_for('import_incidents'))
        if not file.filename.lower().endswith('.csv'):
            flash('Only .csv files are supported.', 'danger')
            return redirect(url_for('import_incidents'))

        try:
            stream = io.StringIO(file.stream.read().decode('utf-8-sig'))
            reader = csv.DictReader(stream)
        except Exception:
            flash('Could not read that file. Make sure it is a valid CSV export from ThreaSense.', 'danger')
            return redirect(url_for('import_incidents'))

        existing_blotters = {b for (b,) in db.session.query(Incident.blotter_no).all()}
        added, skipped, errors = 0, 0, 0

        for row in reader:
            try:
                blotter_no = (row.get('Blotter No') or '').strip()
                # Skip rows with no type at all (blank lines)
                if not (row.get('Incident Type') or '').strip():
                    continue
                # Avoid duplicate import — same blotter number already in this DB
                if blotter_no and blotter_no in existing_blotters:
                    skipped += 1
                    continue
                # If the source file has no blotter number (older export), it is
                # assigned from the row's primary key after insertion below.

                def _parse_dt(s):
                    s = (s or '').strip()
                    if not s: return None
                    for fmt in ('%Y-%m-%d %H:%M', '%Y-%m-%d'):
                        try: return datetime.strptime(s, fmt)
                        except ValueError: continue
                    return None

                filed_at = _parse_dt(row.get('Date Filed'))
                severity = (row.get('Severity','Low') or '').strip() or 'Low'
                status   = (row.get('Status','Open') or '').strip() or 'Open'
                if severity not in SEVERITIES:
                    severity = 'Low'
                if status not in STATUSES:
                    status = 'Open'

                inc = Incident(
                    blotter_no    = blotter_no or None,
                    incident_type = (row.get('Incident Type','') or '').strip()[:100],
                    complainant   = clean_optional_text(row.get('Complainant')),
                    complainant_age = parse_age(row.get('Complainant Age')),
                    complainant_address = clean_optional_text(row.get('Complainant Address')),
                    complainant_contact = clean_optional_text(row.get('Complainant Contact')),
                    respondent    = clean_optional_text(row.get('Respondent')),
                    respondent_age = parse_age(row.get('Respondent Age')),
                    respondent_address = clean_optional_text(row.get('Respondent Address')),
                    location      = clean_optional_text(row.get('Location')),
                    zone          = clean_optional_text(row.get('Purok')),
                    severity      = severity,
                    status        = status,
                    responder     = clean_optional_text(row.get('Responder')),
                    description   = clean_optional_text(row.get('Description')),
                    # Date Filed is a PHT wall-clock value (that is also what
                    # the CSV export writes). Keep it as-is for the incident
                    # date, but store created_at in UTC so display and monthly
                    # grouping agree.
                    incident_date = filed_at or phtnow(),
                    resolved_at   = _parse_dt(row.get('Date Resolved')),
                    created_at    = ph_local_to_utc(filed_at) if filed_at else utcnow(),
                    created_by    = session['user_id'],
                )
                db.session.add(inc)
                if not blotter_no:
                    db.session.flush()
                    inc.blotter_no = f"BLT-{datetime.now().year}-{inc.id:04d}"
                    blotter_no = inc.blotter_no
                existing_blotters.add(blotter_no)
                added += 1
            except Exception:
                errors += 1
                continue

        db.session.commit()
        log_action('IMPORT_INCIDENTS', 'Incidents',
                  f'Imported CSV: {added} added, {skipped} duplicate(s) skipped, {errors} row error(s)')

        if added:
            flash(f'Import complete — {added} new incident(s) added, {skipped} duplicate(s) skipped.', 'success')
        else:
            flash(f'No new incidents were added. {skipped} duplicate(s) skipped, {errors} row error(s).', 'warning')
        return redirect(url_for('incidents'))

    return render_template('incidents_import.html')


def init_db():
    with app.app_context():
        db.create_all()
        # Lightweight schema migrations for SQLite (keeps existing data).
        # SQLAlchemy's create_all() won't add columns to existing tables.
        try:
            with db.engine.connect() as conn:
                cols = [r[1] for r in conn.exec_driver_sql("PRAGMA table_info(incident)").fetchall()]
                if "responder" not in cols:
                    conn.exec_driver_sql("ALTER TABLE incident ADD COLUMN responder TEXT")
                if "complainant_address" not in cols:
                    conn.exec_driver_sql("ALTER TABLE incident ADD COLUMN complainant_address TEXT")
                if "complainant_contact" not in cols:
                    conn.exec_driver_sql("ALTER TABLE incident ADD COLUMN complainant_contact TEXT")
                if "complainant_age" not in cols:
                    conn.exec_driver_sql("ALTER TABLE incident ADD COLUMN complainant_age INTEGER")
                if "respondent_age" not in cols:
                    conn.exec_driver_sql("ALTER TABLE incident ADD COLUMN respondent_age INTEGER")
                if "respondent_address" not in cols:
                    conn.exec_driver_sql("ALTER TABLE incident ADD COLUMN respondent_address TEXT")
                user_cols = [r[1] for r in conn.exec_driver_sql("PRAGMA table_info(user)").fetchall()]
                if "auth_version" not in user_cols:
                    conn.exec_driver_sql(
                        "ALTER TABLE user ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0")
        except Exception as exc:
            app.logger.warning('Schema migration skipped: %s', exc)


        # Seed the initial accounts first: residents and incidents reference
        # created_by=1, and foreign keys are enforced on SQLite.
        #
        # Never ship a known password. The operator can supply strong initial
        # passwords with THREASENSE_ADMIN_PASSWORD / THREASENSE_SECRETARY_PASSWORD;
        # otherwise a random one is generated and printed once on this console.
        if not User.query.filter_by(username='admin').first():
            supplied = {}
            for key, env_name in (
                ('admin', 'THREASENSE_ADMIN_PASSWORD'),
                ('secretary', 'THREASENSE_SECRETARY_PASSWORD'),
            ):
                value = (os.environ.get(env_name) or '').strip()
                if value and len(value) < MIN_PASSWORD_LENGTH:
                    print(f"[ThreaSense] WARNING: {env_name} is shorter than "
                          f"{MIN_PASSWORD_LENGTH} characters; generating a random password instead.")
                    value = ''
                supplied[key] = value
            generated = []
            initial_admin_pw = supplied['admin']
            initial_sec_pw = supplied['secretary']
            if not initial_admin_pw:
                initial_admin_pw = secrets.token_urlsafe(12)
                generated.append(('admin', initial_admin_pw))
            if not initial_sec_pw:
                initial_sec_pw = secrets.token_urlsafe(12)
                generated.append(('secretary', initial_sec_pw))
            db.session.add_all([
                User(username='admin',     password=generate_password_hash(initial_admin_pw), role='captain',   full_name='Barangay Captain'),
                User(username='secretary', password=generate_password_hash(initial_sec_pw),   role='secretary', full_name='Barangay Secretary'),
            ])
            db.session.commit()
            print("[OK] Initial accounts created.")
            if generated:
                print("  Generated first-run passwords (shown ONCE — store them securely):")
                for username, password in generated:
                    print(f"    {username}: {password}")
                print("  Change them after the first sign-in.")

        # Sample residents and incidents are TRAINING DATA ONLY. They are skipped
        # by default so a real barangay deployment never starts with fictitious
        # names, phone numbers or blotter entries. Opt in explicitly for demos.
        seed_demo = (os.environ.get('THREASENSE_SEED_DEMO') or '').strip().lower() in (
            '1', 'true', 'yes', 'on')
        if not seed_demo:
            print("[OK] Demo data skipped (production-safe default). "
                  "Set THREASENSE_SEED_DEMO=1 for a training/demo install.")
        else:
            # Seed sample residents
            if Resident.query.count() == 0:
                from datetime import date as ddate
                seeds = [
                    ('Juan dela Cruz',      ddate(1979,3,12),  'Male',   'Married',  '0900-000-0001', 'Blk 1 Lot 2', 'Purok 1', True),
                    ('Maria Clara Santos',  ddate(1996,7,8),   'Female', 'Single',   '0900-000-0002', 'Blk 2 Lot 4', 'Purok 2', False),
                    ('Pedro Reyes',         ddate(1957,11,20), 'Male',   'Widowed',  '0900-000-0003', 'Blk 1 Lot 7', 'Purok 1', True),
                    ('Ana Marie Garcia',    ddate(1992,4,15),  'Female', 'Married',  '0900-000-0004', 'Blk 3 Lot 1', 'Purok 3', False),
                    ('Carlos Miguel Fernandez', ddate(2000,9,3), 'Male', 'Single',   '0900-000-0005', 'Blk 2 Lot 9', 'Purok 2', False),
                    ('Rosa Linda Aquino',   ddate(1973,1,28),  'Female', 'Married',  '0900-000-0006', 'Blk 4 Lot 3', 'Purok 4', True),
                    ('Jose Antonio Ramos',  ddate(1985,6,17),  'Male',   'Separated','0900-000-0007', 'Blk 3 Lot 5', 'Purok 3', False),
                    ('Luz Elena Torres',    ddate(1966,10,5),  'Female', 'Widowed',  '0900-000-0008', 'Blk 5 Lot 2', 'Purok 5', True),
                    ('Roberto Bautista',    ddate(1990,2,22),  'Male',   'Married',  '0900-000-0009', 'Blk 1 Lot 10','Purok 1', True),
                    ('Lourdes Cruz',        ddate(1983,8,14),  'Female', 'Married',  '0900-000-0010', 'Blk 2 Lot 6', 'Purok 2', False),
                    ('Eduardo Villanueva',  ddate(1970,5,30),  'Male',   'Married',  '0900-000-0011', 'Blk 4 Lot 8', 'Purok 4', True),
                    ('Carmela Dizon',       ddate(1998,12,1),  'Female', 'Single',   '0900-000-0012', 'Blk 3 Lot 11','Purok 3', False),
                    ('Rodrigo Mendoza',     ddate(1955,7,19),  'Male',   'Married',  '0900-000-0013', 'Blk 5 Lot 6', 'Purok 5', True),
                    ('Teresita Flores',     ddate(1968,3,7),   'Female', 'Married',  '0900-000-0014', 'Blk 1 Lot 4', 'Purok 1', False),
                    ('Alfredo Soriano',     ddate(1987,9,25),  'Male',   'Single',   '0900-000-0015', 'Blk 2 Lot 12','Purok 2', False),
                    ('Natividad Lim',       ddate(1961,4,18),  'Female', 'Widowed',  '0900-000-0016', 'Blk 4 Lot 5', 'Purok 4', True),
                    ('Danilo Pascual',      ddate(1994,11,9),  'Male',   'Single',   '0900-000-0017', 'Blk 3 Lot 7', 'Purok 3', False),
                    ('Gloria Manalo',       ddate(1975,6,23),  'Female', 'Married',  '0900-000-0018', 'Blk 5 Lot 9', 'Purok 5', False),
                    ('Ernesto Castillo',    ddate(1963,2,14),  'Male',   'Married',  '0900-000-0019', 'Blk 1 Lot 8', 'Purok 1', True),
                    ('Maribel Navarro',     ddate(2001,8,6),   'Female', 'Single',   '0900-000-0020', 'Blk 2 Lot 3', 'Purok 2', False),
                    ('Simplicio Aguilar',   ddate(1978,10,31), 'Male',   'Married',  '0900-000-0021', 'Blk 4 Lot 11','Purok 4', True),
                    ('Corazon Dela Rosa',   ddate(1989,1,16),  'Female', 'Married',  '0900-000-0022', 'Blk 3 Lot 2', 'Purok 3', False),
                    ('Victorino Padilla',   ddate(1952,9,4),   'Male',   'Widowed',  '0900-000-0023', 'Blk 5 Lot 4', 'Purok 5', True),
                    ('Analiza Reyes',       ddate(2003,5,20),  'Female', 'Single',   '0900-000-0024', 'Blk 1 Lot 11','Purok 1', False),
                    ('Marcelo Santos',      ddate(1971,12,28), 'Male',   'Married',  '0900-000-0025', 'Blk 2 Lot 8', 'Purok 2', True),
                    ('Rowena Gutierrez',    ddate(1982,7,11),  'Female', 'Separated','0900-000-0026', 'Blk 3 Lot 9', 'Purok 3', False),
                    ('Bernardo Ocampo',     ddate(1969,3,26),  'Male',   'Married',  '0900-000-0027', 'Blk 4 Lot 2', 'Purok 4', True),
                    ('Felicidad Salazar',   ddate(1958,11,15), 'Female', 'Widowed',  '0900-000-0028', 'Blk 5 Lot 7', 'Purok 5', False),
                    ('Renato Domingo',      ddate(1995,4,9),   'Male',   'Single',   '0900-000-0029', 'Blk 1 Lot 6', 'Purok 1', False),
                    ('Imelda Concepcion',   ddate(1977,8,22),  'Female', 'Married',  '0900-000-0030', 'Blk 2 Lot 10','Purok 2', True),
                ]
                for fn, bd, gn, cs, ct, ad, pk, hh in seeds:
                    db.session.add(Resident(
                        full_name=fn, birthday=bd, gender=gn, civil_status=cs,
                        contact=ct, address=ad+', '+pk, purok=pk,
                        is_household_head=hh, status='Active',
                        created_by=1,
                        created_at=datetime(2025, 1, 15) if hh else datetime(2025, 3, 10)
                    ))
                db.session.commit()
                print("[OK] 30 sample residents seeded.")

            # Seed sample incidents
            if Incident.query.count() == 0:
                sample_incidents = [
                    # (type, complainant, respondent, location, zone, severity, status, description, date_offset_days)
                    ('Theft',             'Juan dela Cruz',       'Carlos Miguel Fernandez', 'Purok 1, near sari-sari store',       'Purok 1', 'High',     'Resolved', 'Complainant reported that respondent stole a mobile phone worth PHP 8,000 from his residence while he was at work.',                          -120),
                    ('Assault',           'Pedro Reyes',          'Unknown Male',             'Purok 1, basketball court',           'Purok 1', 'Critical', 'Ongoing',  'Complainant was physically assaulted by an unidentified male near the basketball court. Sustained bruises on the left arm.',                   -110),
                    ('Noise Disturbance', 'Maria Clara Santos',   'Alfredo Soriano',          'Purok 2, Block 2 residence',          'Purok 2', 'Low',      'Resolved', 'Complainant reported that respondent was playing loud music past midnight. Respondent was warned and complied.',                             -105),
                    ('Drug-Related',      'Barangay Captain',     'Danilo Pascual',           'Purok 3, alley near basketball court', 'Purok 3', 'Critical', 'Ongoing',  'Suspected drug paraphernalia found during routine patrol. Case referred to PNP Station 8 for further investigation.',                        -98),
                    ('Domestic Violence', 'Rowena Gutierrez',     'Jose Antonio Ramos',       'Purok 3, Block 3 residence',          'Purok 3', 'High',     'Ongoing',  'Complainant reported repeated physical abuse by live-in partner. Temporary Protection Order requested and endorsed to DSWD.',               -90),
                    ('Vandalism',         'Roberto Bautista',     'Unknown Juveniles',        'Purok 1, Block 1 perimeter wall',     'Purok 1', 'Low',      'Closed',   'Perimeter wall of complainant\'s property was spray-painted with graffiti. Estimated damage PHP 2,500. Case settled amicably.',              -85),
                    ('Trespassing',       'Lourdes Cruz',         'Unknown Male',             'Purok 2, residential backyard',       'Purok 2', 'Medium',   'Resolved', 'Unknown male found inside complainant\'s backyard at night. No items stolen. Security report filed.',                                        -80),
                    ('Theft',             'Eduardo Villanueva',   'Simplicio Aguilar',        'Purok 4, public market area',         'Purok 4', 'High',     'Resolved', 'Complainant\'s motorcycle helmet was stolen from the public market parking area. CCTV footage reviewed.',                                    -75),
                    ('Noise Disturbance', 'Carmela Dizon',        'Marcelo Santos',           'Purok 3, Block 3 boundary',           'Purok 3', 'Low',      'Closed',   'Complainant reported loud videoke session past 10 PM. Respondent agreed to stop after barangay mediation.',                                 -70),
                    ('Assault',           'Analiza Reyes',        'Unknown Female',           'Purok 1, public market',              'Purok 1', 'Medium',   'Resolved', 'Complainant was slapped by an unknown woman following a verbal altercation over a market stall space. Mediation conducted.',                 -65),
                    ('Drug-Related',      'Barangay Secretary',   'Renato Domingo',           'Purok 1, near creek',                 'Purok 1', 'Critical', 'Closed',   'Resident reported individual acting suspiciously near the creek. Upon inspection, prohibited substances found. Referred to PNP.',            -60),
                    ('Domestic Violence', 'Natividad Lim',        'Bernardo Ocampo',          'Purok 4, Block 4 residence',          'Purok 4', 'High',     'Ongoing',  'Complainant sustained injuries from alleged physical assault by husband. Medical certificate secured. Referral to WCPD filed.',              -55),
                    ('Trespassing',       'Rodrigo Mendoza',      'Unknown Persons',          'Purok 5, farm lot',                   'Purok 5', 'Medium',   'Resolved', 'Three unknown individuals found gathering coconuts from complainant\'s private lot without permission. Warning issued.',                     -50),
                    ('Theft',             'Luz Elena Torres',     'Unknown Person',           'Purok 5, jeepney terminal',           'Purok 5', 'Medium',   'Open',     'Complainant reported her handbag containing PHP 3,200 cash and personal documents was snatched at the terminal.',                          -45),
                    ('Vandalism',         'Teresita Flores',      'Unknown Juveniles',        'Purok 1, Block 1 chapel wall',        'Purok 1', 'Low',      'Closed',   'Chapel perimeter wall vandalized with spray paint. Damage estimated at PHP 1,800. Community clean-up organized.',                          -42),
                    ('Noise Disturbance', 'Corazon Dela Rosa',    'Danilo Pascual',           'Purok 3, residential area',           'Purok 3', 'Low',      'Closed',   'Complainant reported construction noise starting at 4 AM. Respondent reminded of barangay ordinance on noise hours.',                      -38),
                    ('Assault',           'Jose Antonio Ramos',   'Unknown Male',             'Purok 3, waiting shed',               'Purok 3', 'High',     'Open',     'Complainant reported being punched by an unknown male who fled the scene after a road altercation. CCTV footage requested.',                 -35),
                    ('Drug-Related',      'Barangay Captain',     'Unknown Individuals',      'Purok 2, vacant lot',                 'Purok 2', 'Critical', 'Ongoing',  'Anonymous tip received regarding drug activity in vacant lot. Coordinated operation with PNP conducted. Investigation ongoing.',             -30),
                    ('Theft',             'Rosa Linda Aquino',    'Carlos Miguel Fernandez',  'Purok 4, Block 4 residence',          'Purok 4', 'High',     'Open',     'Complainant reported that electric fan and two sacks of rice were stolen from her residence. Neighbor identified as suspect.',              -25),
                    ('Domestic Violence', 'Imelda Concepcion',    'Marcelo Santos',           'Purok 2, Block 2 residence',          'Purok 2', 'Critical', 'Ongoing',  'Complainant reported being struck with a wooden object. Injuries documented. Suspect temporarily detained pending investigation.',           -20),
                    ('Vandalism',         'Ernesto Castillo',     'Unknown Juveniles',        'Purok 1, water station',              'Purok 1', 'Medium',   'Open',     'Water station pipes and signage vandalized overnight. Estimated repair cost PHP 4,500. Residents affected.',                                 -18),
                    ('Trespassing',       'Gloria Manalo',        'Unknown Male',             'Purok 5, backyard garden',            'Purok 5', 'Low',      'Resolved', 'Complainant found unknown male in her backyard harvesting vegetables. Male was warned and escorted out. No further action.',                  -14),
                    ('Noise Disturbance', 'Felicidad Salazar',    'Renato Domingo',           'Purok 5, Block 5 residence',          'Purok 5', 'Low',      'Closed',   'Loud music and party noise reported past midnight. Barangay tanod responded and asked respondent to lower volume.',                        -10),
                    ('Theft',             'Ana Marie Garcia',     'Unknown Person',           'Purok 3, public transport stop',      'Purok 3', 'Medium',   'Open',     'Complainant\'s mobile phone was grabbed by a motorcycle-riding individual at the transport stop. Incident reported to PNP.',                 -7),
                    ('Assault',           'Victorino Padilla',    'Unknown Male',             'Purok 5, basketball court',           'Purok 5', 'Critical', 'Open',     'Elderly complainant struck on the head during a heated argument at the basketball court. Rushed to BHC. Suspect unidentified.',              -5),
                    ('Drug-Related',      'Barangay Captain',     'Unknown Individual',       'Purok 4, near school',                'Purok 4', 'Critical', 'Open',     'Report received of suspected drug dealing near the elementary school. Immediate coordination with PNP Station 8 initiated.',                 -3),
                    ('Noise Disturbance', 'Maribel Navarro',      'Alfredo Soriano',          'Purok 2, Block 2',                    'Purok 2', 'Low',      'Open',     'Complainant reported loud music from respondent\'s home during daytime. Verbal warning issued by barangay personnel.',                       -2),
                    ('Domestic Violence', 'Carmela Dizon',        'Unknown Male',             'Purok 3, rented room',                'Purok 3', 'High',     'Open',     'Complainant reported physical abuse by live-in partner. Medical examination coordinated. Case being documented for filing.',                  -1),
                ]

                for (itype, comp, resp, loc, zone, sev, stat, desc, day_offset) in sample_incidents:
                    inc_utc   = utcnow() + timedelta(days=day_offset)
                    inc_local = as_ph_time(inc_utc).replace(tzinfo=None)
                    resolved_utc = (inc_utc + timedelta(days=5)) if stat in ('Resolved','Closed') else None
                    resolved_local = as_ph_time(resolved_utc).replace(tzinfo=None) if resolved_utc else None
                    seed_inc = Incident(
                        incident_type = itype,
                        complainant   = comp,
                        respondent    = resp,
                        location      = loc,
                        zone          = zone,
                        severity      = sev,
                        status        = stat,
                        description   = desc,
                        responder     = 'Bravo 1-01',
                        incident_date = inc_local,
                        created_at    = inc_utc,
                        resolved_at   = resolved_local,
                        created_by    = 1,
                    )
                    assign_blotter_no(seed_inc)
                    db.session.commit()
                print("[OK] 28 sample incidents seeded.")

app.jinja_env.globals['enc_id'] = enc_id
app.jinja_env.globals['calc_age'] = calc_age


def verify_encryption():
    """Fail loudly if the configured key cannot read existing records."""
    try:
        sample = Incident.query.filter(Incident.complainant.isnot(None)).first()
        if sample is None:
            return
        value = sample.complainant
        if not value:
            return
        try:
            _fernet.decrypt(value.encode("utf-8"))
        except Exception:
            # EncryptedText returns the raw token when decryption fails, so a long
            # space-free value here means the key does not match the database.
            if len(value) > 80 and " " not in value:
                raise SystemExit(
                    "[ThreaSense] ENCRYPTION_KEY does not match the database. "
                    "Restore the key that encrypted these records; generating a new key would destroy them."
                )
    except SystemExit:
        raise
    except Exception as exc:
        print(f"[ThreaSense] WARNING: encryption self-check skipped ({exc}).")


def startup_self_check():
    """Run the encryption check (and a legacy default-password reminder) in context."""
    with app.app_context():
        verify_encryption()
        # Only relevant for databases created by older builds; fresh installs
        # get random first-run passwords or the operator-supplied env values.
        for username, legacy_default in (('admin', 'admin123'), ('secretary', 'sec123')):
            user = User.query.filter_by(username=username).first()
            if user and check_password_hash(user.password, legacy_default):
                print(f"[ThreaSense] WARNING: account '{username}' still uses the old "
                      f"default password; change it now.")


if __name__ == '__main__':
    init_db()
    startup_self_check()
    import socket
    try:    local_ip = socket.gethostbyname(socket.gethostname())
    except: local_ip = '127.0.0.1'
    listen_host = os.environ.get('THREASENSE_HOST', '0.0.0.0')
    listen_port = int(os.environ.get('THREASENSE_PORT', '5000'))
    print("\n" + "="*55)
    print("  ThreaSense — Barangay Intelligence System")
    print(f"  Local:   http://127.0.0.1:{listen_port}")
    print(f"  Network: http://{local_ip}:{listen_port}")
    print(f"  Data:    {DB_PATH}")
    print("="*55)
    print("  First-run passwords are printed once on first start, never stored in source.")
    print("  Set THREASENSE_ADMIN_PASSWORD / THREASENSE_SECRETARY_PASSWORD to choose them.")
    print("="*55 + "\n")

    if os.environ.get('FLASK_DEBUG'):
        # Development only: never enable this on the barangay PC.
        app.run(host='127.0.0.1', port=listen_port, debug=True)
    else:
        from waitress import serve
        serve(app, host=listen_host, port=listen_port, threads=8)

# ─────────────────────────────────────────────
# RESIDENT MODULE
# ─────────────────────────────────────────────
