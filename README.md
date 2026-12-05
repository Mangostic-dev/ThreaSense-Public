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
![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)

---

## Contents

- [Features](#features)
- [How the system works](#how-the-system-works)
- [Evaluator guide](#evaluator-guide)
- [Privacy and security model](#privacy-and-security-model)
- [Tech stack](#tech-stack)
- [Quick start](#quick-start-windows)
- [Configuration](#configuration)
- [Tests](#tests)
- [Project structure](#project-structure)
- [Known limitations](#known-limitations)
- [Data ethics](#data-ethics)
- [Reporting security issues](#reporting-security-issues)
- [License](#license)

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

## How the system works

ThreaSense is a classic server-rendered Flask application. The browser talks to
one Flask process; that process owns the SQLite database and the encryption key.
There is no external service, worker queue, cloud model, or telemetry endpoint.

```mermaid
flowchart LR
    Staff["Barangay staff<br/>Captain / Secretary"] -->|"Browser over LAN or HTTPS"| Flask["Flask application<br/>app.py"]
    Flask --> Gate["Auth, CSRF, role guard,<br/>login throttle"]
    Gate --> Routes["Resident, incident, user,<br/>analytics, report routes"]
    Routes --> ORM["SQLAlchemy models"]
    ORM --> Crypto["Fernet encryption<br/>for PII fields"]
    Crypto --> SQLite[("SQLite database<br/>WAL mode")]
    Routes --> PDF["ReportLab PDF report"]
    Routes --> CSV["CSV import / export"]
    Routes --> Forecast["Offline forecasting<br/>forecasting.py"]
    Forecast --> SQLite
    Backup["backup.py / tools/collect_bundle.py"] --> SQLite
    PDF --> Staff
    CSV --> Staff
```

### Main components

| File / folder | Responsibility |
|---|---|
| `app.py` | Flask app, database models, authentication, RBAC, incident/resident/user routes, CSV handling, PDF report |
| `forecasting.py` | Offline scikit-learn forecaster with rolling-origin backtest and rule-based fallback |
| `threasecrets.py` | Resolves `SECRET_KEY` and `ENCRYPTION_KEY`; generates a protected `secrets.env` on first run |
| `backup.py` | Consistent SQLite snapshots using SQLite's backup API |
| `tools/collect_bundle.py` | Passphrase-sealed monthly collection bundle (database + optional secrets) |
| `tools/decrypt_export.py` | Restores a bundle and exports readable CSV |
| `tools/preflight_deploy.py` | Read-only deployment readiness checks |
| `templates/` | Jinja2 pages for dashboard, residents, incidents, users, audit, reports |
| `static/` | CSS, JavaScript, icons, logos, and vendored frontend libraries |

### Request pipeline

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as Flask
    participant G as Session + CSRF + role guard
    participant D as SQLite
    B->>F: POST /incidents/add
    F->>G: Check session, CSRF token, Captain/Secretary role
    G-->>F: Allowed
    F->>D: Encrypt PII fields and INSERT
    D-->>F: New row ID
    F-->>B: 302 redirect to /incidents/view/<encrypted-token>
```

Record URLs use an encrypted token, not a raw database ID. The server decrypts
the token, looks up the record, and returns `404` for invalid or tampered tokens.

### Roles

| Capability | Captain | Secretary |
|---|---|---|
| View dashboard, residents, incidents, analytics | Yes | Yes |
| Add and edit residents and incidents | Yes | Yes |
| Export CSV and generate the PDF report | Yes | Yes |
| Manage users, reset passwords, deactivate users | Yes | No |
| View the audit log | Yes | No |
| Deactivate residents | Yes | No |
| Change the barangay report identity | Environment config | Environment config |

### What is encrypted

The following fields are stored through a Fernet-encrypted column type:

- Resident full name, address, and contact number.
- Incident complainant, respondent, complainant address, complainant contact,
  respondent address, and location.
- Household-head names and other free-text personal fields.

Passwords are one-way hashes, not encrypted values. Audit metadata such as the
action, timestamp, IP address, and record code remains searchable in plaintext so
the audit trail stays useful.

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

## Evaluator guide

This section is for IT evaluators, instructors, or panel members who need to see
the system working. **Do not use production resident data or production
passwords for an evaluation.**

### Option 1 — hosted demo

If the project owner provided a hosted demo URL and accounts, use those.
Credentials are intentionally **not stored in this public repository**. The
hosted instance should contain synthetic demo data only. Ask the owner to rotate
or destroy the demo after the evaluation.

### Option 2 — run locally with synthetic data

Follow [Quick start](#quick-start-windows) to install and start the app, but
turn on the synthetic demo dataset **before the first launch**:

```powershell
# Windows PowerShell
$env:THREASENSE_SEED_DEMO = "1"
python app.py
```

```bat
REM Windows Command Prompt
set THREASENSE_SEED_DEMO=1
python app.py
```

```bash
# macOS / Linux
export THREASENSE_SEED_DEMO=1
python app.py
```

Open <http://localhost:5000>. On a fresh database the console prints random
passwords for `admin` (Captain) and `secretary` (Secretary) **once**. Copy them
before closing the console.

To choose your own evaluation passwords instead, set both variables **before
the first start**:

```powershell
$env:THREASENSE_ADMIN_PASSWORD = "your-own-evaluation-password"
$env:THREASENSE_SECRETARY_PASSWORD = "your-own-evaluation-password"
$env:THREASENSE_SEED_DEMO = "1"
python app.py
```

Do not set these variables on a real deployment unless you intend to create the
initial accounts with those values. Once the database exists, changing the
variables does not change existing passwords.

The demo dataset contains **30 synthetic residents and 28 synthetic incidents**.
It is created only when `THREASENSE_SEED_DEMO=1` and the resident/incident
tables are empty. It is not real barangay data.

### Suggested 15–20 minute walkthrough

1. **Sign in as Captain** using `admin` and the password printed by the console.
2. **Dashboard.** Review the KPI cards, recent incidents, purok breakdown,
  30-day threat indicator, and forecast card. If the forecast shows the
  rule-based fallback, that is expected when monthly history is short.
3. **Residents.** Search for a resident, open the profile, add a new resident,
  assign a household head, and try invalid input such as a blank name, a future
  birthday, or a contact number that is too short.
4. **Incidents.** File a new incident. Note the automatic blotter number, change
  its status, and open the detail page. Confirm the URL contains an encrypted
  token rather than a sequential database ID.
5. **Analytics.** Filter by purok, review the charts, and download the PDF
  report. Check the cover identity, executive summary, purok tables,
  recommendations, and sign-off pages.
6. **Users and audit.** As Captain, create a Secretary account, change a
  password, deactivate a user, and open the Audit page to confirm the actions
  were recorded.
7. **Role check.** Sign out and sign in as Secretary. Confirm that Users, Audit,
  user deactivation, and resident deactivation are unavailable or rejected.
8. **CSV.** Export residents and incidents, inspect the headers, and re-import a
  small CSV file.
9. **Persistence.** Stop and restart the application. Confirm that the records
  are still present.
10. **Offline check.** Open the browser developer tools, switch to the Network
    tab, and confirm the page loads without requests to external domains.

### What evaluators should verify

The checklist below is the short version. For the formal UAT script, ISO/IEC
25010:2023 instrument, and Technology Acceptance Model questionnaire, see
[SYSTEM_OBJECTIVES.md](SYSTEM_OBJECTIVES.md).

- [ ] Login works, and first-run passwords are random rather than hard-coded.
- [ ] Dashboard, analytics, and the forecast card render.
- [ ] Resident and incident create/edit/view flows work.
- [ ] Validation rejects blank names, invalid dates, and short passwords.
- [ ] Secretary cannot reach Captain-only routes such as Users and Audit.
- [ ] CSRF protection rejects missing or forged tokens.
- [ ] The PDF report generates and downloads.
- [ ] CSV export/import round-trips correctly.
- [ ] Audit log records sign-in, data changes, exports, and report generation.
- [ ] The app works without an internet connection.
- [ ] Personal fields are not readable as plaintext in the SQLite file.
- [ ] Restarting the app preserves the records.
- [ ] The repository contains no real resident records, credentials, or client seal.

### Optional: inspect encryption at rest

After creating a resident, inspect the raw SQLite values:

```bash
python -c "import sqlite3; c=sqlite3.connect('instance/threaSense.db'); print(c.execute('select code, full_name, contact from resident limit 3').fetchall())"
```

The `full_name` and `contact` values should appear as encrypted tokens, not
readable text. The application decrypts them only inside the authenticated
process.

### Evaluation notes

- The public repository uses neutral placeholder values for the barangay
  identity and seal. A real deployment must set its own.
- Hosted demo credentials, if any, are provided separately by the project owner
  and are deliberately excluded from this repository.
- See [Known limitations](#known-limitations) for operational constraints.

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
and hardening steps. A reference list of variable names is available at
[.env.example](.env.example). That file contains placeholders only; ThreaSense
reads OS environment variables and does **not** auto-load a `.env` file.
Never commit a filled-in `.env` or a real `secrets.env`.

## Tests

The test harnesses use isolated temporary databases and never touch a live
installation.

```bash
python tests/smoke_test.py
python tests/security_test.py
python tests/redteam_test.py
python tests/forecasting_test.py
python tests/bundle_test.py
python tools/preflight_deploy.py --strict
```

`tools/preflight_deploy.py --strict` is a production readiness gate. It deliberately
flags demo data, so run it against a clean production install, not an evaluator
demo database.

## Project structure

```text
.
|-- app.py                  # Flask application, models, routes, PDF report
|-- forecasting.py          # Offline ML forecasting + rule-based fallback
|-- threasecrets.py         # Secret loading and first-run key generation
|-- backup.py               # SQLite backup helper
|-- open_browser.py         # Opens the browser when the server is ready
|-- wsgi.py                 # WSGI entry point
|-- requirements.txt        # Pinned dependencies
|-- Procfile                # PaaS process definition
|-- START.bat               # One-click Windows launcher
|-- harden_deploy.ps1       # NTFS/ACL hardening for a deployed PC
|-- .env.example            # Reference environment variables (not auto-loaded)
|-- LICENSE                 # Apache License 2.0
|-- SECURITY.md             # Security disclosure policy
|-- docs/                   # Deployment, security, model and requirements docs
|   |-- DEPLOYMENT.md
|   |-- SECURITY_HARDENING.md
|   |-- MODEL_CARD.md
|   `-- SYSTEM_OBJECTIVES.md
|-- tests/                  # Functional, security and model test harnesses
|   |-- smoke_test.py
|   |-- security_test.py
|   |-- redteam_test.py
|   |-- forecasting_test.py
|   `-- bundle_test.py
|-- tools/                  # Admin, bundle and preflight utilities
|   |-- collect_bundle.py
|   |-- decrypt_export.py
|   |-- preflight_deploy.py
|   `-- seed_full_records.py
|-- templates/              # Jinja2 pages
`-- static/                 # CSS, JS, icons, logos, vendored libraries
```

## Known limitations

- **Single process.** SQLite and the in-process login throttle assume one
  application process on one machine. Do not run multiple workers or multiple
  replicas against the same database.
- **Advisory forecasting.** The forecast estimates incident pressure from
  limited monthly history. It is not causal analysis, and it falls back to a
  rule-based indicator when the sample is too small.
- **No forced first-login rotation.** The console prints random first-run
  passwords once; the operator must change them after signing in.
- **Placeholder identity.** The public repository ships a neutral barangay name
  and placeholder seal. Real deployments must configure their own identity and
  replace the placeholder seal.
- **SQLite backups.** Backups are plain SQLite files unless the operator seals
  them with `tools/collect_bundle.py` or stores them on an encrypted volume.
- **Demo data is synthetic.** The optional demo dataset is for training and
  evaluation only, not a real barangay baseline.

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

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the
full text.

Copyright 2026 Mangostic-dev.
