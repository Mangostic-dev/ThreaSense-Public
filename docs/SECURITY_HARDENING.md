# ThreaSense — Security Hardening & Offline Deployment Pack

**Audience:** the person who installs, copies, or turns over ThreaSense on a
barangay desktop.

**Scope:** application-level hardening plus a repeatable deployment preflight.
This is an internal adversarial regression pack, **not** a third-party
certification. No system can be guaranteed vulnerability-free, and no test can
prove that the Windows PC, the staff account, the LAN, or physical access are
secure.

**Privacy rule:** every check in this pack runs locally. Nothing is uploaded to
a cloud AI service, and no resident data, source code, key, or backup leaves the
barangay PC.

---

## 1. What this pack adds

| File | Purpose |
|---|---|
| `tests/redteam_test.py` | Offline adversarial regression suite against a throwaway database. Codifies the useful parts of an AI red-team methodology without using a cloud model. |
| `tools/preflight_deploy.py` | Read-only deployment readiness check. Finds default passwords in old backups, leftover demo data, debug mode, secrets-file problems, plain-HTTP LAN exposure, and missing post-rotation backups. |
| `THREASENSE_SEED_DEMO` gate in `app.py` | Fresh installs no longer create 30 sample residents and 28 sample incidents by default. Demo data is opt-in only. |
| `SECURITY_HARDENING.md` | This clean-copy and turnover checklist. |

The live `instance/threaSense.db` is never modified by either script. Both open
it read-only. Tests create their own temp databases.

### Commands

```powershell
python tests/redteam_test.py            # 118 checks, exit 0 = no VULN found
python tests/redteam_test.py --verbose  # print every passing check
python tools/preflight_deploy.py        # read-only readiness report
python tools/preflight_deploy.py --strict
python tools/preflight_deploy.py --json
python tools/preflight_deploy.py --skip-backups   # fast live-system check
```

Exit codes for `tools/preflight_deploy.py`:

| Code | Meaning |
|---|---|
| `0` | No FAIL findings. WARN findings may still need review. |
| `1` | At least one blocking FAIL, or WARN under `--strict`. |
| `2` | Harness error (bad path, unreadable file, unexpected exception). |

`--strict` treats WARN as a failure. Use it for formal turnover.

---

## 2. Production-safe demo data

`app.py` used to seed sample residents and incidents whenever the tables were
empty. That is useful for a demonstration and unacceptable for a real barangay.

The seeder is now behind an explicit opt-in:

```text
THREASENSE_SEED_DEMO=1
```

Truthy values are `1`, `true`, `yes`, and `on`. Anything else, including an
unset variable, skips the sample residents and incidents. Initial staff accounts
are still created; only the fictitious records are skipped.

**Production:** leave `THREASENSE_SEED_DEMO` unset.

**Training/demo:** set it explicitly before the first start:

```powershell
$env:THREASENSE_SEED_DEMO = "1"
python app.py
```

`tests/security_test.py` and `tests/redteam_test.py` set the variable themselves because
their authorization checks need reference records. `tests/smoke_test.py` sets it only
as a fallback when it cannot copy a live database.

To verify the gate yourself:

```powershell
$env:THREASENSE_SEED_DEMO = $null
$env:THREASENSE_DB_PATH = "$env:TEMP\ts-gate\threaSense.db"
python -c "import app; app.init_db()"
```

The console must say `Demo data skipped (production-safe default)`.

---

## 3. Clean copy to the barangay desktop

Do **not** copy the whole working folder and hope for the best. A working folder
contains the live database, pre-rotation backups, the secrets file, and
`__pycache__`. Copy the application code, then provision data and secrets
deliberately.

### 3.1 Never copy these

| Path / pattern | Why |
|---|---|
| `instance/` | Live database, WAL/SHM files, and sometimes the secrets file. |
| `backups/` | Old snapshots may contain default passwords and demo residents. |
| `*.db`, `*.db-wal`, `*.db-shm` | Resident records and audit history. |
| `*.env`, `.env`, `secrets.env` | `SECRET_KEY` and `ENCRYPTION_KEY`. Losing or leaking this is the highest-impact mistake. |
| `*.key`, `.dev_fernet.key` | Legacy encryption key. Must be migrated and deleted, never shipped. |
| `.git/` | Repository history is not needed on the barangay PC. |
| `__pycache__/`, `venv/` | Rebuild on the target machine; do not carry compiled or machine-specific files. |

### 3.2 Example clean copy

```powershell
$src = "C:\path\to\ThreaSense"
$dst = "D:\ThreaSense"

robocopy $src $dst /E `
  /XD instance backups __pycache__ .git venv `
  /XF *.db *.db-wal *.db-shm *.env *.key .dev_fernet.key

if ($LASTEXITCODE -ge 8) { throw "Copy failed with code $LASTEXITCODE" }
```

Then confirm the copy is clean:

```powershell
Get-ChildItem D:\ThreaSense -Recurse -Force |
  Where-Object { $_.Name -match '\.(db|db-wal|db-shm|env|key)$' }
```

That command must print nothing.

### 3.3 Install dependencies on an offline PC

`START.bat` runs `pip install` on every start. On a disconnected barangay PC,
prepare a local wheelhouse once on an internet-connected machine with the same
Python version and architecture:

```powershell
py -3 -m pip download -r requirements.txt -d D:\ThreaSense\wheelhouse
```

Copy `wheelhouse\` with the app, then install without network access:

```powershell
py -3 -m pip install --no-index --find-links D:\ThreaSense\wheelhouse -r D:\ThreaSense\requirements.txt
```

Keep `requirements.txt` fully pinned. `tools/preflight_deploy.py` fails if a
requirement is unpinned, because an unpinned rebuild is not reproducible.

---

## 4. First start and account rotation

1. Start the app once on the target PC:
   ```powershell
   cd D:\ThreaSense
   .\START.bat
   ```
2. The console prints the first-run `admin` and `secretary` passwords **once**.
   Write them down, sign in, and change both immediately.
3. Create individual accounts for every staff member. Do not share the Captain
   account.
4. Keep at least one active Captain; the app refuses to demote the last one.
5. Confirm the old defaults are rejected:
   ```powershell
   python tools/preflight_deploy.py --skip-backups
   ```
   The live database must pass `no account still uses a legacy default password`.

### Password and session rules

- Minimum length is 10 characters by default (`THREASENSE_MIN_PASSWORD_LENGTH`).
- Use 12+ characters for Captain accounts.
- Five failed attempts per account, or twenty per IP, trigger HTTP 429.
- Changing a password bumps `auth_version` and invalidates existing sessions.
- Sessions expire after 30 idle minutes by default
  (`THREASENSE_SESSION_MINUTES`).

---

## 5. Secrets and the encryption key

The secrets file contains two values:

| Key | Consequence if lost | Consequence if leaked |
|---|---|---|
| `SECRET_KEY` | Existing sessions are invalidated; users sign in again. | An attacker who also knows the cookie format may forge sessions. |
| `ENCRYPTION_KEY` | Every encrypted name, contact, address, and narrative becomes unreadable. **There is no recovery without a backup of this key.** | Anyone with a database copy can decrypt resident PII. |

### Rules

1. Keep the secrets file at `%PROGRAMDATA%\ThreaSense\secrets.env`, not in the
   app folder and not in the repository.
2. Run the ACL hardening script on the deployment machine, as Administrator,
   after the first successful start:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\harden_deploy.ps1                 # dry run: prints what would change
   .\harden_deploy.ps1 -Apply -ServiceAccount ".\ThreaSenseSvc"
   ```
3. Back up `secrets.env` **separately** from the database: one encrypted USB
   copy and one printed copy in a locked cabinet. A database backup without the
   key is unusable for encrypted fields.
4. Never email, chat, or cloud-sync the secrets file.
5. On a hardened deployment, set `THREASENSE_ALLOW_SECRET_BOOTSTRAP=0` so a
   missing secrets file is a hard startup failure instead of silent
   regeneration.
6. If the key is lost, stop. Do not generate a new key over existing data. The
   app will refuse to read the old ciphertext and `verify_encryption()` will
   fail loudly.
7. If the key is leaked, treat every resident record as exposed. Rotate the key
   with a planned re-encryption procedure, rotate all passwords, and follow the
   barangay's data-breach process.

---

## 6. LAN exposure and TLS

The default listener is `0.0.0.0:5000`, which means other devices on the
barangay LAN can reach the app. That is convenient and risky.

**Minimum for turnover:**

- Put the app behind a TLS reverse proxy (for example Caddy, nginx, or IIS with
  a local certificate) and set:
  ```powershell
  $env:THREASENSE_HTTPS = "1"
  ```
  This enables the `Secure` cookie flag and HSTS.
- Or keep the app loopback-only and restrict access to the machine itself:
  ```powershell
  $env:THREASENSE_HOST = "127.0.0.1"
  ```
- If LAN access is required without TLS, restrict the Windows Firewall rule to
  the specific staff device IP addresses. Do not expose port 5000 to the whole
  network or to guest Wi-Fi.
- Do not port-forward the app to the internet.
- Keep Windows, Python, and the dependencies patched. Run:
  ```powershell
  python -m pip_audit -r requirements.txt
  ```

`tools/preflight_deploy.py` reports plain-HTTP LAN exposure as WARN. Under
`--strict`, it blocks turnover.

---

## 7. Backups: rotate, verify, encrypt, test

`backup.py` uses SQLite `VACUUM INTO`, verifies `integrity_check`, and compares
row counts before keeping a snapshot. That protects against torn copies. It
does **not** encrypt the snapshot file.

### Correct sequence after a password rotation

1. Stop relying on old snapshots. They may still contain `admin123` / `sec123`.
2. Create a fresh post-rotation snapshot:
   ```powershell
   python backup.py
   ```
3. Verify it (the script already does this, but confirm the output):
   ```text
   [backup] OK  ...\threaSense-YYYYMMDD_HHMMSS.db
   [backup] rows {...}
   ```
4. Encrypt the snapshot and store it off the barangay PC:
   ```powershell
   7z a -t7z -mhe=on -p "E:\Secure\threaSense-YYYYMMDD.7z" "backups\threaSense-YYYYMMDD_HHMMSS.db"
   ```
   Use a strong passphrase stored separately from the archive.
5. Delete or quarantine pre-rotation snapshots. Do not leave them in the
   turnover folder.
6. Test a restore on a spare machine:
   ```powershell
   Copy-Item .\backups\threaSense-YYYYMMDD_HHMMSS.db .\instance\threaSense.db
   python -c "import app; app.verify_encryption()"
   ```
   Confirm the row counts and that resident names decrypt.

`tools/preflight_deploy.py` fails if any backup still accepts a legacy default
password, contains demo residents, is corrupt, or if the newest backup is older
than the last recorded password change.

### Backup storage

- Prefer a BitLocker-encrypted volume or an AES-256 archive.
- Keep at least one copy off the PC and offline (USB in a locked cabinet).
- Do not store backups inside the web-served application folder.
- Test a restore before turnover. An untested backup is a hope, not a backup.

---

## 8. Current preflight findings and how to clear them

The first run of the pack against the working copy found the following. These
are expected until the operator performs the cleanup; they are not new code
defects.

| Finding | Severity | Action |
|---|---|---|
| Live database contains 30 demo residents | **FAIL** | Remove the sample residents and incidents before turnover, or start the production install from a clean database. |
| 24 old backups still accept `admin123` / `sec123` | **FAIL** | Delete or quarantine pre-rotation snapshots. Create a fresh post-rotation backup. |
| All 30 backups contain demo residents | **FAIL** | Keep demo snapshots out of the turnover set; they are training material only. |
| Backups are plain SQLite files | WARN | BitLocker volume or 7-Zip AES-256 archive with a separate passphrase. |
| LAN listener is plain HTTP on `0.0.0.0:5000` | WARN | TLS reverse proxy + `THREASENSE_HTTPS=1`, or firewall to trusted devices. |
| Backups are inside the install folder | WARN | Exclude `backups/` from the clean copy; keep an encrypted off-box copy. |

Clear the FAILs, rerun `python tools/preflight_deploy.py --strict`, and keep the
output with the turnover records.

---

## 9. What the red-team suite covers

`tests/redteam_test.py` runs 118 checks against a throwaway database. It is an
adversarial regression suite, not a replacement for a third-party assessment.

| Area | Examples |
|---|---|
| Anonymous attack surface | Protected GETs and POSTs refused; no anonymous writes. |
| Authentication | Legacy defaults, SQLi in username, wrong password, session rotation, cookie flags, HTTP 429 throttling. |
| Authorization | Secretary blocked from audit, users, captain-only edits and deactivations; captain retains access. |
| Object references | Raw integer IDs, malformed tokens, tampered Fernet tokens and nonexistent IDs return 404. |
| CSRF | Missing, forged, and cross-session tokens rejected; valid token accepted. |
| Injection | SQLi in login/search/filter, stored XSS in residents and incidents, template syntax, CSV formula injection. |
| Uploads | Traversal filenames, wrong extensions, invalid encoding, 16 MB limit. |
| Headers and disclosure | CSP, nosniff, frame options, referrer/permissions/COOP/CORP, no-store, sensitive paths, TRACE, Host header. |
| Cryptography | Slow password hashes, Fernet PII at rest, key not in cookie, audit trail, logout and auth-version invalidation. |
| Backup/restore | `VACUUM INTO`, integrity check, row-count match, restore. |
| Hygiene | Pinned requirements, `.gitignore`, no tracked database/secrets/backups, no hardcoded default password. |
| Production gate | Fresh startup with no `THREASENSE_SEED_DEMO` creates zero residents/incidents and two accounts. |

A PASS means the tested control behaved correctly under the tested conditions.
It does **not** mean the application is guaranteed secure against every future
attack.

---

## 10. Turnover checklist

Print this and tick each item.

- [ ] Clean copy created with `robocopy` exclusions; no `*.db`, `*.env`, `*.key`,
      `backups/`, or `instance/` in the destination.
- [ ] Dependencies installed offline from a pinned wheelhouse.
- [ ] Fresh production start with `THREASENSE_SEED_DEMO` unset; console says
      `Demo data skipped`.
- [ ] First-run passwords recorded, then changed; individual staff accounts
      created.
- [ ] `python tools/preflight_deploy.py --strict` reports **0 FAIL** (and no accepted
      WARN under strict).
- [ ] Secrets file in `%PROGRAMDATA%\ThreaSense\secrets.env`, ACL hardened with
      `harden_deploy.ps1 -Apply`.
- [ ] Secrets backed up separately from the database (encrypted USB + printed
      copy in a locked cabinet).
- [ ] TLS enabled (`THREASENSE_HTTPS=1`) or LAN access restricted by firewall.
- [ ] Fresh post-rotation backup created, verified, encrypted, and stored
      off-box.
- [ ] Pre-rotation backups and demo snapshots removed or quarantined.
- [ ] Restore tested on a spare machine; encrypted names decrypt.
- [ ] `python tests/redteam_test.py` reports 0 VULN.
- [ ] `python tests/security_test.py` reports 0 VULN.
- [ ] `python tests/smoke_test.py` reports 0 failed.
- [ ] `python tests/forecasting_test.py` reports 0 failed.
- [ ] `python -m pip_audit -r requirements.txt` reports no known vulnerabilities.
- [ ] Barangay staff trained on shared-PC hygiene, logout, and incident reporting.
- [ ] Turnover evidence (preflight output, test summaries, backup manifest)
      filed with the barangay.

---

## 11. Residual risks

These remain after the pack and must be managed operationally:

1. **Internal testing only.** The suite shares the developer's assumptions and
   can miss classes of bugs. A third-party penetration test is still advisable
   before formal turnover of a large deployment.
2. **Plain HTTP on the LAN.** Without TLS, credentials and session cookies can
   be intercepted by anyone on the same network.
3. **Physical access.** An unlocked PC, a shared Windows account, or a copied
   database bypasses application controls. Use BitLocker, screen lock, and
   individual Windows accounts.
4. **Backups are not encrypted by the app.** The operator must encrypt archives
   or use an encrypted volume.
5. **Secrets-file handling.** Loss makes PII unrecoverable; leakage exposes it.
   This is a process risk, not something code can fully solve.
6. **Old credentials in history.** Any pre-rotation backup or git history that
   contained a default password remains sensitive until deleted and all
   affected passwords are rotated.
7. **Dependency supply chain.** Pinning and `pip-audit` reduce risk; they do not
   eliminate a compromised package or a compromised build machine.
8. **AI-assisted review is not a guarantee.** This pack deliberately does not
   send source code or resident data to a cloud model. The offline suite is a
   regression net, not proof of invulnerability.

---

## 12. Why Claude-Red was not run against this deployment

Claude-Red (`SnailSploit/Claude-Red`) is a library of offensive-security
`SKILL.md` prompts for an AI agent. It is not a local scanner and it is not an
application dependency. Using it as intended would require sending source code
and possibly sample data to a cloud model, which conflicts with the requirement
that resident data never leaves the barangay PC.

The useful part — adversarial thinking, attack categories, and verification —
is implemented locally in `tests/redteam_test.py` and `tools/preflight_deploy.py`. No
offensive tooling is pointed at the live database, and no cloud AI is involved.

---

**Status:** internal hardening pack complete. The system passes the local
adversarial and functional suites, but remains subject to the residual risks
above. Re-run the preflight and red-team suite after every dependency update,
schema change, password rotation, or deployment copy.
