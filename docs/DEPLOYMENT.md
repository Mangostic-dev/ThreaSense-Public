# ThreaSense — Deployment & Operations Guide

This guide covers putting ThreaSense on the barangay PC, locking it down, and
keeping the records recoverable. It reflects the hardened build: no secrets in
source, WAL-mode SQLite, waitress instead of the Flask dev server, collision-free
blotter numbers, paginated lists, and verified backups.

---

## 1. What runs where

| Item | Default location |
|---|---|
| Application code | the deployed folder (e.g. `C:\ThreaSense`) |
| Database | `C:\ThreaSense\instance\threaSense.db` (or `THREASENSE_INSTANCE_DIR`) |
| Secrets | `%PROGRAMDATA%\ThreaSense\secrets.env` (or `THREASENSE_SECRETS_FILE` / env vars) |
| Backups | `C:\ThreaSense\backups\` (or `THREASENSE_BACKUP_DIR`) |
| HTTP | waitress on port 5000, LAN-accessible |

The server must run on **one** machine. Other PCs use a browser; they never touch
the database file.

---

## 2. First run

1. Install Python 3.11+ and check **Add Python to PATH**.
2. Copy the application code using the clean-copy procedure in
   [`SECURITY_HARDENING.md`](SECURITY_HARDENING.md). Do **not** copy
   `instance/`, `backups/`, `*.db`, `*.env`, or `*.key` from a development
   machine.
3. Double-click `START.bat`.
   - Installs packages (includes `waitress`).
   - Creates a database snapshot in `backups\` if a database already exists.
   - Starts waitress (not the debug server) and opens the browser.
4. On first start, `secrets.env` is generated with a random `SECRET_KEY` and the
   existing `ENCRYPTION_KEY`. The legacy `instance/.dev_fernet.key` is migrated
   into it and removed.
5. **Immediately copy `secrets.env` to a separate USB/printed record.** Losing
   `ENCRYPTION_KEY` makes every encrypted field unrecoverable.
6. Sample residents and incidents are **not** created by default. For a training
   or demonstration install only, set `THREASENSE_SEED_DEMO=1` before the first
   start. Leave it unset for a real barangay deployment.

**First-run accounts.** The build no longer ships a known password. When the
user table is empty, it creates two accounts:

| Username | Role | First-run password |
|---|---|---|
| `admin` | captain | random, printed once on the console |
| `secretary` | secretary | random, printed once on the console |

Write the printed passwords down before closing the console, sign in, and change
both through **Users**. To choose the first-run passwords yourself, set
`THREASENSE_ADMIN_PASSWORD` and `THREASENSE_SECRETARY_PASSWORD` before the very
first start (only used when the user table is empty). Both must be at least 10
characters.

If the console output was lost, an administrator can reset a password through
**Users → Edit** while signed in as the other account. If both accounts are
unavailable, restore the most recent database backup (section 4).

### Barangay report identity (PDF)

The **Analytics → Download PDF report** button produces the official report.
Set these variables on the barangay PC (System Properties → Environment
Variables, or `setx`) so the cover carries the correct official header:

| Variable | Example | Shown on the report |
|---|---|---|
| `THREASENSE_BARANGAY_NAME` | `Sample` | `BARANGAY SAMPLE` |
| `THREASENSE_MUNICIPALITY` | `Sample City` | `City of Sample City` |
| `THREASENSE_PROVINCE` | `Sample Province` | `Province of Sample Province` |
| `THREASENSE_OFFICE` | `Office of the Punong Barangay` | Office line under the barangay |

The public build **defaults to neutral placeholder values**. Set the variables
on the deployment machine so the report carries the correct official header.
Restart ThreaSense after changing them. If a value is cleared, the report falls
back to the neutral **Republic of the Philippines / Office of the Punong
Barangay** header without inventing a barangay name. The report reference
(`TS-YYYY-MMDD-HHMM`), period covered, generation time (PHT/GMT+8), page numbers,
and signature blocks are generated automatically.

### Report seals (logos)

The cover can show two seals side by side: the **DILG** seal on the left and a
**barangay** seal on the right. Both are transparent PNGs, so they sit directly
on the navy header without a white image box:

- `static\logos\dilg.png` — DILG seal.
- `static\logos\barangay_seal.png` — transparent, trimmed copy of your own
  `barangay.png`. The public repository ships a neutral placeholder, not a real
  barangay seal. Replace both files on the deployment machine with the official
  seal. The report skips missing files automatically. If the barangay adopts a
  new logo, replace both `barangay.png` (used in the app) and
  `barangay_seal.png` (used on the PDF cover).

### Offline AI threat forecasting

ThreaSense ships a small machine-learning forecaster that trains inside the app
on the barangay's own **complete** monthly incident history. It forecasts the
month after the last complete month, reports its backtest error, best simple
baseline, skill score, empirical range, and confidence, and falls back to the
rule-based 30-day indicator when history is too short or the libraries are
missing.

| Item | Detail |
|---|---|
| Dependencies | `numpy==2.5.4`, `scipy==1.18.1`, `scikit-learn==1.9.1` (installed by `START.bat`) |
| Extra disk space | roughly 100–150 MB in the Python environment |
| Network | none during training or prediction |
| Data used | purok, severity, and date only — no names, contacts, addresses, or narratives |
| Training window | complete calendar months only; the open month is excluded |
| Baselines | last-month persistence, rolling 3-month mean, purok mean, global mean |
| Trust gate | results are advisory unless the model beats the best baseline on at least two folds with skill ≥ 0.05 |
| Model storage | trained in memory; a small bounded cache of aggregate forecasts avoids retraining on every page; no model file to back up |
| Fallback | dashboard, analytics, and PDF keep the rule-based forecast and show the reason |

`START.bat` installs these pins automatically. If a machine cannot install
scikit-learn, the app still starts and shows “Machine-learning forecast
unavailable” with the rule-based card intact. The full model description,
metrics, limitations, and ethical notes are in `MODEL_CARD.md`.

Run `python tests/forecasting_test.py` after deployment to confirm the model and its
fallback paths on that machine.

---

## 3. Lock it down

Recommended: create a dedicated local account for the service and run ThreaSense
under it, so staff accounts can browse the app but cannot edit files.

```powershell
# elevated PowerShell, on the barangay PC
net user ThreaSenseSvc "Strong-Passphrase-Here" /add /comment:"ThreaSense service account"
```

Then, after the first successful start (so `secrets.env` exists):

```powershell
# dry run first - prints every command, changes nothing
.\harden_deploy.ps1 -InstallDir C:\ThreaSense -DataDir C:\ProgramData\ThreaSense -ServiceAccount ".\ThreaSenseSvc"

# apply (ACLs only)
.\harden_deploy.ps1 -Apply -InstallDir C:\ThreaSense -DataDir C:\ProgramData\ThreaSense -ServiceAccount ".\ThreaSenseSvc"

# optional: also point the machine at the protected folders
.\harden_deploy.ps1 -Apply -ConfigureEnvironment -InstallDir C:\ThreaSense -DataDir C:\ProgramData\ThreaSense -ServiceAccount ".\ThreaSenseSvc"
```

What it does:

- Install folder: Administrators/SYSTEM full control, **Users read + execute only**
  (no editing `app.py`, templates, static files).
- Data folder: Administrators/SYSTEM full control, service account modify,
  **Users no access** (no opening or editing the `.db` from Explorer).
- `secrets.env`: read-only attribute, ACL limited to Administrators, SYSTEM and
  the service account.
- Sets machine variables `THREASENSE_INSTANCE_DIR` and `THREASENSE_SECRETS_FILE`
  so the app always uses the protected data folder.
- **Moves** the existing database (plus `-wal`/`-shm` and the legacy key) from
  the install folder into the protected data folder, so locking the install
  folder does not break writes. Stop the server first; the script refuses to run
  while port 5000 is listening.

Rollback: if the service account cannot read the data folder, grant it access
again with `icacls C:\ProgramData\ThreaSense /grant ".\ThreaSenseSvc:(OI)(CI)M"`.
If you need the database back in the install folder, move it back and clear the
two `THREASENSE_*` machine variables.

Notes:

- `START.bat` sets `PYTHONDONTWRITEBYTECODE=1` so Python does not try to write
  `__pycache__` into a read-only folder.
- Do **not** run `harden_deploy.ps1 -Apply` on a developer machine; it will make
  the source folder read-only for your normal account.
- If you run ThreaSense as a Scheduled Task, use the service account and
  "Run whether user is logged on or not".

### Application security controls

These are built in; the environment variables only tune them:

| Control | Default behaviour | Variable |
|---|---|---|
| Password length | Minimum 10 characters | `THREASENSE_MIN_PASSWORD_LENGTH` |
| Login throttling | 5 failures per account, 20 per IP, 15-minute window, HTTP 429 | `THREASENSE_LOGIN_MAX_FAILS`, `THREASENSE_LOGIN_MAX_IP_FAILS`, `THREASENSE_LOGIN_WINDOW` |
| Idle session | 30 minutes, then sign-in is required again | `THREASENSE_SESSION_MINUTES` |
| HTTPS | Plain HTTP on the LAN; set to `1` behind TLS to add HSTS and Secure cookies | `THREASENSE_HTTPS` |
| CSRF | Every state-changing request needs a per-session token; logout is POST-only | - |
| Password change | Invalidates every existing session for that account | - |
| Captain continuity | The last active Captain cannot be demoted or deactivated | - |
| Response caching | Authenticated pages send `Cache-Control: no-store` | - |
| Security headers | CSP, `nosniff`, `SAMEORIGIN`, Referrer-Policy, Permissions-Policy, COOP/CORP | - |

For a LAN-only deployment over plain HTTP, cookies cannot be marked `Secure`
(that would stop the browser from sending them). If the site is exposed beyond
the barangay LAN, put it behind HTTPS and set `THREASENSE_HTTPS=1`.

### Offline security pack

Two local scripts catch deployment mistakes and provide an adversarial
regression net. Neither script sends data anywhere, and neither modifies the live
database.

```powershell
python tools/preflight_deploy.py          # read-only deployment readiness check
python tools/preflight_deploy.py --strict # WARN also blocks turnover
python tests/redteam_test.py              # 118 adversarial checks, exit 0 = no VULN
```

`tools/preflight_deploy.py` checks for:

- accounts and old backups that still accept `admin123` / `sec123`
- leftover demo residents or incidents
- `FLASK_DEBUG` or debug pins
- missing, misplaced, or over-permissive `secrets.env`
- plain-HTTP LAN exposure and HSTS status
- corrupt, unencrypted, stale, or pre-rotation backups
- database/secrets tracked by git and unpinned dependencies

The full clean-copy procedure, turnover checklist, and interpretation of each
finding are in [`SECURITY_HARDENING.md`](SECURITY_HARDENING.md). Clear every
FAIL before handover; review every WARN.

---

## 4. Backups

`backup.py` uses `VACUUM INTO`, which produces a consistent snapshot even while
the server is running. Every snapshot is integrity-checked and row counts are
compared before old snapshots are rotated out.

```bat
python backup.py --keep 30
```

`START.bat` runs one snapshot before each start. For daily protection while the
server stays up, add a Scheduled Task (elevated):

```bat
schtasks /Create /TN "ThreaSense Backup" /SC DAILY /ST 20:00 /RU SYSTEM ^
  /TR "C:\ThreaSense\run_backup.bat"
```

Create a file named `run_backup.bat` in the install folder containing:

```bat
@echo off
cd /d C:\ThreaSense
python backup.py --keep 30
```

Keep the snapshots on a **second physical drive or USB** as well:

```bat
robocopy C:\ThreaSense\backups E:\ThreaSenseBackups /MIR /R:2 /W:5
```

### Encrypt backups

`backup.py` verifies snapshots but does not encrypt the files. Resident PII
columns are encrypted, but password hashes, audit metadata, and record structure
remain readable in a copied `.db`. Store backups on a BitLocker volume, or wrap
each one in an AES-256 archive with a passphrase kept separately:

```powershell
7z a -t7z -mhe=on -p "E:\Secure\threaSense-YYYYMMDD.7z" "backups\threaSense-YYYYMMDD_HHMMSS.db"
```

After a password rotation, create and verify a fresh snapshot, encrypt it, and
delete or quarantine every pre-rotation snapshot. Old backups may still accept
the retired default passwords.

### Monthly collection bundle (passphrase-sealed)

`tools/collect_bundle.py` packages one month of records into a single `.tsb` file that
can be carried on a USB drive and opened on another PC with a passphrase. It is
the supported way to take data off-site without copying a bare database that
nobody can decrypt.

The bundle contains a consistent database snapshot, `secrets.env`, and a
`manifest.json` with row counts, sizes, SHA-256 hashes, and the format version.
The payload is a ZIP encrypted with **AES-256-GCM**; the key is derived from the
passphrase with **scrypt**. No 7-Zip installation is required.

Create it on the barangay PC (prompts twice for the passphrase):

```bat
python tools/collect_bundle.py create --out E:\ThreaSenseBundles
```

Check it before it leaves the building:

```bat
python tools/collect_bundle.py verify --bundle E:\ThreaSenseBundles\threaSense-bundle-YYYYMMDD_HHMMSS.tsb
```

Open it on your desktop:

```bat
python tools/collect_bundle.py unpack --bundle E:\ThreaSenseBundles\threaSense-bundle-....tsb --out D:\Restore\2026-11
```

That folder then contains `threaSense.db`, `secrets.env`, and `manifest.json`.
To read the data without restoring anything:

```bat
python tools/decrypt_export.py --db D:\Restore\2026-11\threaSense.db --secrets D:\Restore\2026-11\secrets.env --out D:\Restore\2026-11\csv
```

Operational rules:

- The bundle deliberately contains the encryption key, so it is only as strong
  as the passphrase. Use a long phrase (12+ characters; a short sentence is
  ideal), keep it out of the bundle folder, and never email it with the file.
- Store bundles on a BitLocker volume. A `.tsb` on a lost USB is still protected
  by the passphrase, but defence in depth is cheaper than a breach.
- Run `verify` immediately after `create`; it checks hashes, row counts,
  database integrity, and that the included key actually decrypts the records.
- Rehearse `unpack` once on the machine that will receive the monthly files
  before the first real collection.
- For a scheduled task, set `THREASENSE_BUNDLE_PASSPHRASE` in the task
  environment instead of typing it. Do not put the passphrase in the same
  folder, script, or USB as the bundles.
- Use `--no-secrets` only for a deliberately read-only archive. Encrypted fields
  in that bundle cannot be read without the original deployment key.

The manifest records `bundle_version` and `sealer`, so a future public-key
sealer can be added without breaking existing archives. Keep old passphrases
until every bundle sealed with them has expired under the retention policy.

### Restore rehearsal (do this once, before handover)

1. Stop the server (`Ctrl+C` in the console).
2. Copy the newest snapshot over `instance\threaSense.db` (delete
   `threaSense.db-wal` / `-shm` if present).
3. Start the server, log in, open an old incident, and check a decrypted field.
4. Record the date of the rehearsal in your turnover notes.

An untested backup is not a backup.

---

## 5. Verification checklist (post-deploy)

Run these once on the barangay PC:

- [ ] `http://<server-ip>:5000` loads from another PC on the LAN.
- [ ] `http://<server-ip>:5000/console` returns **404** (debugger is off).
- [ ] Login works with the printed first-run passwords, and both have been
      changed to unique strong passwords.
- [ ] After a successful sign-in, a **Login successful** toast appears in the
      top-right corner, its progress bar drains in about one second, and the
      dashboard then opens.
- [ ] Signing out shows a **Logged out** toast in the top-right corner of the
      sign-in screen.
- [ ] Login/logout notices are compact corner toasts, never a full-screen
      overlay.
- [ ] Analytics renders the KPI cards, all charts, and the purok heatmap **without
      internet access** (Bootstrap and Chart.js are served from `static\vendor`).
- [ ] Filing an incident produces the next `BLT-<year>-####` number.
- [ ] `instance\threaSense.db-wal` appears while running (WAL active).
- [ ] `python backup.py` reports `OK` and the snapshot opens.
- [ ] `python tools/collect_bundle.py create --out <USB>` reports `OK`, and `verify`
      on the new `.tsb` reports **VERIFIED**.
- [ ] The same bundle was unpacked once on the receiving PC, and
      `tools/decrypt_export.py` produced readable names from it.
- [ ] The bundle passphrase is stored separately from the bundles, and the USB
      holding them is encrypted or kept in a locked cabinet.
- [ ] `python tools/preflight_deploy.py --strict` reports **0 FAIL** (and no accepted
      WARN under strict).
- [ ] `python tests/redteam_test.py` reports **0 VULN**.
- [ ] The clean copy contains no `instance/`, `backups/`, `*.db`, `*.env`, or
      `*.key` files.
- [ ] Demo data is absent unless this is an explicitly labelled training install.
- [ ] Newest backup was created **after** the last password change and is
      encrypted or on an encrypted volume.
- [ ] `secrets.env` is read-only and only admins/service account can open it.
- [ ] A staff (non-admin) account **cannot** edit files in the install folder or
      open the database file.
- [ ] The add-resident form's household picker finds a head by `RES-#####` and
      by name, and two same-named heads show different Resident Nos.
- [ ] Audit Logs shows times in **GMT+8** and the column header says so.
- [ ] **Analytics → Download PDF report** downloads a PDF with the official
      barangay header, report number, page numbers, and sign-off blocks.
- [ ] **Household Overview** shows the 15-25 household-head count, head ages,
      average household size, and member counts.
- [ ] **Blotter Record Overview** shows the severity summary and lists only
      **Medium to Critical** priority cases.
- [ ] The sign-off page has spacious signature lines for the Barangay Captain,
      Barangay Secretary, and Barangay Police Head.
- [ ] The cover shows **two transparent seals** — DILG on the left and the
      barangay seal on the right — with no white image boxes behind them.
      Sources: `static\logos\dilg.png` and `static\logos\barangay_seal.png`.

---

## 6. Resident numbers and household heads

Every resident gets a permanent **Resident No.** derived from the database ID:

```
RES-00001, RES-00002, … RES-00042
```

It is shown on the resident list, the resident profile, the household card, and
in the resident CSV export (first column, plus the head's Resident No.).

When assigning a household head on the add/edit form, staff no longer scroll a
long dropdown. They type part of the **Resident No.** or name and pick from the
results. Each result shows `Resident No. · name · purok · age`, so two residents
named “Maria Santos” are still distinguishable; the picker also warns when a name
is shared.

The form submits an **encrypted token**, not a raw database ID, and the server
re-checks every assignment:

- the chosen resident must exist, be **Active**, and be marked as a household head;
- a resident cannot be their own head;
- circular household chains are rejected;
- a head with registered members cannot be switched to “member” until those
  members are reassigned (prevents silent orphaning);
- choosing “Yes — I am the head” clears any previous head link.

`/api/residents/heads` requires a logged-in session and returns only the
summary fields above.

An existing resident's number never changes, so it is safe to write on paper
forms or use in barangay correspondence.

---

## 7. Known limits (be honest with the barangay)

- **Single server.** SQLite is correct for one barangay on one PC. Do not put the
  `.db` on a shared network drive and do not run multiple server processes.
- **Encrypted search is Python-side.** Name/location/description are encrypted
  with random IVs, so the database cannot `LIKE` them. Search scans and decrypts
  rows; fine at barangay volumes (thousands), not at hundreds of thousands.
- **Cloud hosting needs PostgreSQL.** PaaS filesystems are ephemeral; the SQLite
  file and secrets would be lost on redeploy. The included `Procfile` is for a
  Linux host with a persistent disk only.
- **`ENCRYPTION_KEY` loss = data loss.** There is no recovery path by design.
- **Internal security testing only.** `tests/security_test.py` and `tests/redteam_test.py`
  are internal grey-box suites, not a third-party certification. They can share
  the developer's blind spots. No system is guaranteed vulnerability-free.
- **Backups are not encrypted by the app.** Use BitLocker or an AES-256 archive;
  an unencrypted snapshot still exposes password hashes and audit metadata.
- **Plain HTTP on the LAN is a residual risk.** Use TLS and
  `THREASENSE_HTTPS=1`, or restrict the firewall to trusted staff devices.
- **Demo data is opt-in only.** If a demonstration copy is made, label it and
  never merge its database into the production installation.

---

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `database is locked` | Ensure only one server process runs; WAL + `busy_timeout` are enabled in this build. |
| `ENCRYPTION_KEY does not match the database` | Wrong `secrets.env` restored; put back the key that encrypted the records. |
| Browser opens too early | `open_browser.py` waits up to 90 s for the port; check the console for a startup error. |
| Port 5000 in use | Set `THREASENSE_PORT` (e.g. `set THREASENSE_PORT=5001`) before starting. |
| Staff can edit files | `harden_deploy.ps1 -Apply` was not run, or the user is a local Administrator. |
