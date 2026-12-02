# ThreaSense — System Objectives, Testing, and Evaluation Guide

**Version:** 1.0  
**Date:** 2026-11-13  
**System:** ThreaSense Barangay Intelligence System

This document maps each stated project objective to the implemented feature, the
verification evidence, and the evaluation instruments needed for ISO/IEC
25010:2023 and the Technology Acceptance Model (TAM).

---

## 1. Objective-to-implementation mapping

| # | Specific objective | Implemented capability | Where | Status / evidence |
|---|---|---|---|---|
| 1 | Centralized, secure, organized resident database | SQLite database with resident registry, household links, encrypted PII, archive/restore backup, CSV import/export, search and filters | `app.py`, `instance/threaSense.db`, `backup.py`, `templates/residents.html` | Smoke test: resident CRUD, household validation, encryption-at-rest, export/import all pass |
| 2 | Digitized incident reporting and blotter records | Incident form, automatic blotter numbers (`BLT-YYYY-####`), edit history, CSV import/export, PDF report | `app.py`, `templates/incident_form.html`, `templates/incident_view.html` | Smoke test: incident CRUD, blotter uniqueness, CSV round-trip, PDF generation pass |
| 3 | Real-time incident and case-status tracking | Statuses (`Open`, `Ongoing`, `Resolved`, `Closed`), resolution timestamps, dashboard KPIs, recent-incident feed, filters, search | `app.py`, `templates/dashboard.html`, `templates/incidents.html` | Smoke test: status transitions, `resolved_at` stamping/clearing, dashboard and list render |
| 4 | Automated reports for incidents, residents, community safety | Monthly report, comprehensive PDF report, incident CSV, resident CSV, analytics data | `app.py` (`/report/pdf`, `/reports/monthly`, `/incidents/export`, `/residents/export`) | Smoke test: PDF magic bytes and size, CSV content, monthly report with bad parameters |
| 5 | Dashboard analytics and visualizations | KPI cards, incidents-per-purok bar chart, purok heat map, 30-day rule-based threat indicator, **offline ML forecast-month outlook** with ranges and baseline skill, status breakdown, trend charts, and an at-a-glance hover breakdown on the incident page | `templates/dashboard.html`, `templates/incidents.html`, `templates/analytics.html`, `static/analytics.js`, `forecasting.py`, Chart.js | Smoke test: dashboard, analytics, ML forecast card, purok cards, hover content, and purok filter pass |
| 6 | Role-based access control | Captain / Secretary roles; server-side decorators on every sensitive route; users and audit log restricted to Captain; deactivation enforced per request | `app.py` (`login_required`, `role_required`), `templates/users.html` | Smoke test: secretary is denied Users, Audit, user deactivation, and resident deactivation |
| 7 | Appropriate web technologies | Flask 3 + SQLAlchemy + SQLite backend; Jinja2/Bootstrap 5/Chart.js front-end; waitress/gunicorn deployment; local assets for offline use | `app.py`, `requirements.txt`, `wsgi.py`, `Procfile` | Smoke test plus live waitress run |
| 8 | Security mechanisms | PBKDF2/scrypt password hashing, Fernet encryption for PII, HttpOnly + SameSite cookies, CSRF tokens on all POST forms, security headers, parameterized ORM queries, audit trail | `app.py`, `templates/*.html` | Smoke test: CSRF token rendered and enforced, headers present, PII encrypted at rest |
| 9 | Functional and user acceptance testing | Re-runnable automated functional suite plus manual UAT script in this document | `smoke_test.py`, `forecasting_test.py`, `QA_EVALUATION.md` | **266 passed, 0 warnings, 0 failed**; forecasting suite **57/57**; prior live HTTP run **295/295** plus **12/12** ML page checks |
| 10 | ISO/IEC 25010:2023 and TAM evaluation | Evaluation instrument outline and scoring guide in sections 4–5 | this document | Ready for IT-expert and end-user evaluation |
| 11 | Barangay implementation | Deployment guide, backup/restore procedure, startup scripts, role and password guidance | `DEPLOYMENT.md`, `START.bat`, `backup.py` | Deployment instructions complete; first-run passwords are generated per install, then changed by the operator |
| 12 | AI-powered threat forecasting | Offline scikit-learn model trained on complete local monthly purok history; rolling-origin backtest selects Ridge Regression or Random Forest and compares against persistence/rolling/purok/global baselines; forecast-month count/score/level per purok with empirical 80% ranges, data-quality flags, confidence, skill score, hotspot, dashboard/analytics/PDF output, and rule-based fallback | `forecasting.py`, `forecasting_test.py`, `MODEL_CARD.md` | Forecasting suite 57/57; smoke test renders ML card, ranges, baseline, cutoff, and fallback; security test confirms no PII fields and graceful degradation |

---

## 2. Security controls implemented

| Control | Implementation |
|---|---|
| Password storage | Werkzeug `generate_password_hash` (scrypt/PBKDF2), never plaintext; minimum 10 characters |
| PII encryption at rest | Fernet `EncryptedText` for complainant, respondent, addresses, contacts, resident names, locations |
| Session security | Signed session cookie, `HttpOnly`, `SameSite=Lax`, 30-minute idle lifetime, rotated on sign-in, invalidated on password change, optional `Secure` via `THREASENSE_HTTPS=1` |
| Login protection | Per-account and per-IP failure throttling with HTTP 429 lockout; generic error messages; CSRF-protected login |
| CSRF | Per-session token in every POST form; `before_request` rejects missing/invalid tokens; AJAX returns HTTP 400 JSON; logout is POST-only |
| Access control | `login_required` reloads the account every request; `role_required` enforces Captain-only routes; the last active Captain cannot be demoted or deactivated |
| Transport hardening | CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, HSTS when `THREASENSE_HTTPS=1` |
| Response caching | Authenticated pages send `Cache-Control: no-store` |
| Audit trail | Login/logout, create/edit/deactivate, imports, exports, PDF generation, with IP and timestamp |
| Data integrity | SQLite WAL, foreign keys, busy timeout, integrity checks, startup key validation, automatic backups |
| Input validation | Server-side whitelists for roles, severities, statuses, puroks; age range checks; blank-name/type rejection; CSV formula-injection neutralisation |
| Production-safe seeding | Sample residents/incidents are opt-in via `THREASENSE_SEED_DEMO`; fresh production installs start empty |
| Deployment verification | `preflight_deploy.py` (read-only readiness checks) and `redteam_test.py` (118 offline adversarial regression checks) with no cloud AI or data egress |

**Deployment action still required:** record the random `admin` / `secretary`
first-run passwords printed once on the console, then change both after the
first sign-in. Alternatively supply `THREASENSE_ADMIN_PASSWORD` and
`THREASENSE_SECRETARY_PASSWORD` before the very first start. Before turnover,
clear every FAIL from `python preflight_deploy.py --strict` and follow the
clean-copy checklist in `SECURITY_HARDENING.md`.

---

## 3. Functional test evidence

```bat
cd ThreaSense
python smoke_test.py
python smoke_test.py --verbose
```

- Runs against a throwaway copy of `instance/threaSense.db`; the live database is untouched.
- Covers anonymous access, both accounts, every route, role enforcement, incident/resident/user CRUD, household rules, CSV import/export, PDF, audit trail, validation, encryption, CSRF, and database integrity.
- Expected result: `EXIT=0`, `266 passed, 0 warnings, 0 failed`.
- Run `python security_test.py --verbose` for the security/penetration harness. It
  seeds a fresh temp database and checks headers, auth throttling, password
  policy, CSRF, RBAC, IDOR, injection, uploads, session invalidation, encryption,
  and caching. Expected result: `87 PASS, 0 VULN, 1 INFO`; the INFO item records
  that HSTS is off in the default plain-HTTP configuration.
- Run `python redteam_test.py --verbose` for the offline adversarial suite. It
  covers anonymous attack surface, authentication/session attacks, role
  separation, token tampering, CSRF, SQLi, stored XSS, template/CSV injection,
  uploads, headers, cryptography, backup/restore, hygiene, and the production
  demo-data gate. Expected result: `118 PASS, 0 VULN, 1 INFO`.
- Run `python preflight_deploy.py --strict` before turnover. It is read-only and
  checks the live database, every backup snapshot, the secrets file/ACL, debug
  mode, LAN/TLS exposure, backup freshness/encryption, and git hygiene. On the
  current working copy it correctly flags demo rows and pre-rotation backups;
  clear those findings using `SECURITY_HARDENING.md`.
- Run `python forecasting_test.py --verbose` for the model contract: level bands,
  empty/short-history fallbacks, missing-library fallback, purok coverage,
  non-negative and coherent predictions, barangay-level aggregation,
  complete-month cutoff, PHT timezone handling, baseline/skill gating,
  prediction ranges, reporting gaps, seasonality gate, caching, determinism,
  unknown-zone filtering, and a source scan proving no PII field is referenced.
  Expected result: `57 passed, 0 warnings, 0 failed`.
- The live QA walkthrough (`qa_live.py`, kept outside the repo in the QA temp
  folder) exercises the same flows over real HTTP against a waitress server:
  `295 passed, 0 failed, 0 warnings` on the prior build. A separate ML HTTP
  check verified the dashboard card, analytics table, model name, confidence,
  forecast month, privacy disclaimer, and PDF (`12/12`); the current build is
  re-covered by `smoke_test.py` (266/266), including ML ranges, baseline, cutoff,
  and PDF rendering.
- Model design, metrics, limitations, and ethical guidance are documented in
  `MODEL_CARD.md`.

---

## 4. User Acceptance Testing (UAT) script

Ask representative Captain and Secretary users to perform these tasks and mark
Pass/Fail with comments. Use a copy of the database or a staging install.

| ID | Scenario | Expected result |
|---|---|---|
| UAT-01 | Sign in as Captain with the correct password | Dashboard opens with KPIs and recent incidents |
| UAT-02 | Sign in as Secretary | Secretary dashboard opens; Users and Audit are inaccessible |
| UAT-03 | File a new incident with complainant/respondent name, age, address | Blotter number is generated; record appears in the list |
| UAT-04 | Edit an incident, change status to Resolved, then reopen it | Status changes; resolution time is stamped then cleared |
| UAT-05 | Search for the incident by blotter number and by name | Matching record is found |
| UAT-06 | Register a resident and link a household member | Resident codes are generated; member is linked to the head |
| UAT-07 | Try to deactivate a head who still has active members | Deactivation is refused with a clear message |
| UAT-08 | Import a CSV of incidents | New rows appear with their original dates and no duplicates |
| UAT-09 | Export incidents and residents to CSV | Files download and open correctly |
| UAT-10 | Generate the comprehensive PDF report | Multi-page PDF downloads and contains the expected sections |
| UAT-11 | Open the dashboard and analytics pages | Charts and high-risk purok indicators render |
| UAT-12 | Deactivate a user while that user is signed in | The user's next request is rejected and returns to login |
| UAT-13 | Submit a form after removing the CSRF token | Request is rejected; no data is written |
| UAT-14 | Restart the app and sign in again | Data persists; encryption key check passes |
| UAT-15 | Sign out | Session ends and protected pages redirect to login |
| UAT-16 | Open Dashboard and Analytics | AI forecast shows the forecast month, data cutoff, selected model, confidence, baseline skill, prediction ranges, per-purok predictions, and the offline/privacy disclaimer |
| UAT-17 | Compare the AI forecast with the 30-day rule-based indicator | Both are visible and clearly labelled; the tester can explain why they may differ and can see whether the ML outlook is advisory |

Record: tester name, role, date, device/browser, Pass/Fail, and comments.

---

## 5. ISO/IEC 25010:2023 evaluation instrument

Use a 5-point Likert scale: **1 = Strongly Disagree, 2 = Disagree, 3 = Neutral,
4 = Agree, 5 = Strongly Agree.** Have IT experts rate each statement after using
the system.

### 5.1 Functional suitability
1. The system provides all functions needed for resident and incident management.
2. Outputs (reports, lists, exports) are accurate and complete.
3. Features behave consistently with the documented purpose.
3b. Threat forecasts disclose their model, data cutoff, forecast month, backtest error, baseline skill, prediction range, confidence, and limitations.

### 5.2 Performance efficiency
4. Pages load within an acceptable time on the barangay computer.
5. Searching and filtering large lists remains responsive.
6. PDF and CSV generation complete without freezing the system.

### 5.3 Compatibility
7. The system works on the available browser and operating system.
8. Local assets allow use without a continuous internet connection.
9. CSV exports can be opened by common spreadsheet software.

### 5.4 Interaction capability
10. The interface is easy to understand for first-time users.
11. Forms provide clear labels, validation messages, and confirmation feedback.
12. Navigation and search make common tasks easy to complete.

### 5.5 Reliability
13. The system runs without unexpected errors during normal use.
14. Data remains intact after restarting the application.
15. Backup and restore procedures work as documented.
15b. Forecasting degrades to the rule-based indicator when libraries or history are insufficient.

### 5.6 Security
16. Only authorized roles can access sensitive pages and actions.
17. Resident and incident personal data are protected at rest.
18. The system rejects requests that lack a valid CSRF token.
19. Login and critical actions are recorded in the audit trail.
19a. A production install does not create demo residents or incidents unless
     explicitly enabled.
19b. A repeatable offline preflight and adversarial suite can verify deployment
     readiness without sending data to a cloud service.

### 5.7 Maintainability
20. The code is organized into clear modules and reusable helpers.
21. Configuration is separated from source code.
22. The automated smoke test makes regression checking practical.

### 5.8 Flexibility
23. The system can be adapted to another barangay through configuration.
24. Purok lists, incident types, and account roles can be managed without code changes.
25. The database can be backed up, moved, and restored.

### 5.9 Safety
26. The system prevents accidental deactivation of household heads with active members.
27. Invalid or incomplete records are rejected before saving.
28. Users receive clear warnings before destructive actions.

**Reporting:** compute the mean and standard deviation per characteristic, then
interpret the overall mean using: 4.21–5.00 Excellent, 3.41–4.20 Very Good,
2.61–3.40 Good, 1.81–2.60 Fair, 1.00–1.80 Poor.

---

## 6. Technology Acceptance Model (TAM) instrument

Use the same 5-point Likert scale with actual users (Captain, Secretary, barangay
staff). Keep responses anonymous and pair them with the UAT session.

### Perceived usefulness (PU)
1. Using ThreaSense improves the speed of incident documentation.
2. ThreaSense helps me monitor case status more effectively.
3. ThreaSense makes resident records easier to find and manage.
4. ThreaSense reports support barangay planning and decision-making.
5. Using ThreaSense increases my productivity at work.

### Perceived ease of use (PEOU)
6. Learning to use ThreaSense was easy.
7. The screens and forms are clear and consistent.
8. I can complete common tasks without help.
9. Error messages help me correct mistakes.
10. Navigation between modules is straightforward.

### Attitude toward use (ATU)
11. I like using ThreaSense for barangay work.
12. Using ThreaSense is a good idea for incident management.
13. I would recommend ThreaSense to other barangays.

### Behavioural intention (BI)
14. I intend to keep using ThreaSense in my daily work.
15. I would support full implementation of ThreaSense in the barangay.

**Analysis:** report means per construct and, if the sample is large enough, run
correlation or regression between PU/PEOU and BI. A short open-ended section may
ask for the top three strengths and the top three improvements.

---

## 7. Implementation checklist for the selected barangay

1. Install Python and the pinned packages (`START.bat` handles this).
2. Place the encryption secrets in `C:\ProgramData\ThreaSense\secrets.env` and
   restrict file permissions to the barangay account.
3. Start the app once to create/migrate the database.
4. Record the random `admin` and `secretary` first-run passwords printed on the
   console, sign in, and change both immediately.
5. Create individual accounts for staff; do not share the Captain account.
6. Run `python smoke_test.py` and keep the result as acceptance evidence.
7. Run the UAT script with representative users and archive the signed forms.
8. Schedule `backup.py` and store copies on a separate drive.
9. Conduct the ISO/IEC 25010:2023 and TAM evaluations after the pilot period.
10. Review audit logs and user accounts monthly.
