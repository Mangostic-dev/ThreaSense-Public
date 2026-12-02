# ThreaSense

**A privacy-first barangay incident and resident records system.**

ThreaSense is a single-tenant web application for Philippine barangays. It
digitizes the resident registry, incident/blotter records, household links,
analytics, and the official barangay report while keeping all personal data on
the barangay's own computer.

The system is offline by design: no cloud AI, no external API, and no telemetry.
Personally identifying fields are encrypted at rest, and the SQLite database,
secrets file, and backups stay on the deployment machine.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-encrypted%20PII-003B57?logo=sqlite&logoColor=white)

---

## Features

- **Resident registry** with household heads, purok assignment, search, filters,
  CSV import/export, and safe deactivation.
- **Incident blotter** with automatic blotter numbers, severity, status
  lifecycle, edit history, and encrypted complainant/respondent fields.
- **Dashboard and analytics** with KPI cards, purok heat map, trend charts, and
  a 30-day threat indicator.
- **Offline machine-learning forecasting** of next-month incident pressure per
  purok, with backtest error, baseline skill, confidence, and a rule-based
  fallback when history is too short.
- **Official PDF report** with configurable barangay identity, cover seals,
  executive summary, purok breakdown, recommendations, and sign-off blocks.
- **Role-based access control** for Captain and Secretary, with audit logging,
  CSRF protection, login throttling, and session invalidation.
- **Backup and restore** tools, including passphrase-sealed monthly collection
  bundles for off-site storage.
- **Deployment readiness checks** and a re-runnable test suite.

## Privacy and security model

- Personal data fields are encrypted with Fernet (AES-128-CBC + HMAC).
- Passwords are stored as scrypt/PBKDF2-derived hashes, never plaintext.
- No secret key is committed to the repository. Keys are resolved from the
  environment or a generated `secrets.env` outside the source tree.
- Fresh installations generate random first-run passwords and print them once.
- Authenticated pages are sent with `Cache-Control: no-store`.
- The application has no outbound network calls or third-party analytics.

This repository contains **no production database, backup, secrets file,
credential file, real resident record, or real barangay seal**. The optional
demo dataset is synthetic and is disabled by default. See
[SECURITY_HARDENING.md](SECURITY_HARDENING.md) for the deployment checklist.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11+, Flask 3.1, Flask-SQLAlchemy |
| Database | SQLite (WAL mode, foreign keys) |
| Frontend | Jinja2, Bootstrap 5, Chart.js, local static assets |
| Reporting | ReportLab PDF generation |
| ML | scikit-learn, NumPy, SciPy (with rule-based fallback) |
| Crypto | `cryptography` (Fernet), Werkzeug password hashing |
| Serving | Waitress (Windows) or Gunicorn (Linux) |

## Quick start (Windows)

```bat
git clone https://github.com/Mangostic-dev/ThreaSense-Public.git
cd ThreaSense-Public
START.bat
```

`START.bat` installs the pinned dependencies, snapshots an existing database,
starts the server, and opens the browser at <http://localhost:5000>.

On first start, the console prints random `admin` and `secretary` passwords
**once**. Record them, sign in, and change both through **Users**.

### Manual start

```bash
python -m pip install -r requirements.txt
python app.py
```

For a production-style server:

```bash
python -m waitress --listen=127.0.0.1:5000 wsgi:application
```

### Linux / container

```bash
python -m pip install -r requirements.txt
gunicorn --workers 1 --bind 0.0.0.0:5000 wsgi:application
```

SQLite and the in-process login throttle assume **one application process**.
Do not scale horizontally without moving sessions and the database to shared
services.

## Configuration

Every setting has a safe default. The most useful variables are:

| Variable | Default | Purpose |
|---|---|---|
| `THREASENSE_HOST` | `0.0.0.0` | Bind address |
| `THREASENSE_PORT` | `5000` | HTTP port |
| `THREASENSE_HTTPS` | unset | Set to `1` behind HTTPS; enables secure cookies and HSTS |
| `THREASENSE_BEHIND_PROXY` | unset | Set to `1` when a trusted reverse proxy/tunnel terminates TLS |
| `THREASENSE_BARANGAY_NAME` | `Sample` | Barangay name on the PDF report |
| `THREASENSE_MUNICIPALITY` | `Sample City` | City/municipality on the PDF report |
| `THREASENSE_PROVINCE` | `Sample Province` | Province on the PDF report |
| `THREASENSE_OFFICE` | `Office of the Punong Barangay` | Office line on the PDF report |
| `THREASENSE_SEED_DEMO` | unset | Set to `1` for synthetic demo records only |
| `THREASENSE_ADMIN_PASSWORD` | random | Initial Captain password on a fresh database |
| `THREASENSE_SECRETARY_PASSWORD` | random | Initial Secretary password on a fresh database |
| `THREASENSE_MIN_PASSWORD_LENGTH` | `10` | Minimum password length |

See [DEPLOYMENT.md](DEPLOYMENT.md) for the full list, backup/restore procedure,
and hardening steps. A starter environment file is available at
[.env.example](.env.example).

## Tests

The test harnesses use isolated temporary databases and never touch a live
installation.

```bash
python smoke_test.py
python security_test.py
python redteam_test.py
python forecasting_test.py
python bundle_test.py
python preflight_deploy.py --strict
```

## Project structure

```text
.
├── app.py                  # Flask application, models, routes, PDF report
├── forecasting.py          # Offline ML forecasting + rule-based fallback
├── threasecrets.py         # Secret loading and first-run key generation
├── backup.py               # SQLite backup helper
├── collect_bundle.py       # Passphrase-sealed monthly collection bundle
├── decrypt_export.py       # Bundle restore + CSV export
├── preflight_deploy.py     # Read-only deployment readiness checks
├── smoke_test.py           # Functional test suite
├── security_test.py        # Security test harness
├── redteam_test.py         # Offline adversarial regression suite
├── forecasting_test.py     # Forecasting tests
├── bundle_test.py          # Bundle sealing/restore tests
├── templates/              # Jinja2 pages
├── static/                 # CSS, JS, icons, logos, vendored libraries
├── DEPLOYMENT.md           # Deployment, backup, and operations guide
├── SECURITY_HARDENING.md   # Hardening checklist
├── MODEL_CARD.md           # Forecasting model documentation
└── SYSTEM_OBJECTIVES.md    # Requirements-to-implementation mapping
```

## Data ethics

ThreaSense is intended for legitimate barangay administration under the
Philippine Data Privacy Act (RA 10173). Deployments should:

1. Collect only the data needed for a documented barangay purpose.
2. Restrict access by role and review the audit trail.
3. Keep the encryption key separate from database backups.
4. Retain records only as long as required, then dispose of them securely.
5. Publish or share aggregated statistics, never identifiable records.

## Reporting security issues

Please do not open a public issue for a suspected vulnerability. See
[SECURITY.md](SECURITY.md) for the reporting process.
