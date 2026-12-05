"""Offline deployment preflight for ThreaSense.

Read-only checks that catch the mistakes which matter when the system is copied
to a barangay desktop:

  * still-default passwords, including inside old backup snapshots
  * leftover demo residents / incidents in the live database or backups
  * FLASK_DEBUG left enabled, or the app exposed over plain HTTP on the LAN
  * missing, misplaced or over-permissive secrets file
  * unverified, corrupt or unencrypted backups
  * no backup taken since the last password rotation
  * sensitive files accidentally tracked by git

Nothing is modified: the live database is opened with SQLite ``mode=ro`` and
snapshots are only read + integrity-checked. Safe to run while the app is up.

Usage:
    python preflight_deploy.py
    python preflight_deploy.py --strict        # warnings also fail (exit 1)
    python preflight_deploy.py --json          # machine-readable report
    python preflight_deploy.py --skip-backups  # fast check of the live system

Exit code: 0 when there are no FAIL findings (WARN is allowed unless --strict),
1 when a blocking finding exists, 2 on a harness error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.fernet import Fernet
except Exception:  # pragma: no cover - dependency is pinned in requirements.txt
    Fernet = None  # type: ignore[assignment]

try:
    from werkzeug.security import check_password_hash
except Exception:  # pragma: no cover
    check_password_hash = None  # type: ignore[assignment]

BASE_DIR = Path(__file__).resolve().parents[1]
TABLES = ("incident", "resident", "user", "audit_log")
LEGACY_PASSWORDS = ("admin123", "sec123")

# The 30 names created by the demo seeder. A real deployment should contain
# none of these. The threshold avoids flagging one genuine namesake.
DEMO_NAMES = frozenset({
    "Juan dela Cruz", "Maria Clara Santos", "Pedro Reyes", "Ana Marie Garcia",
    "Carlos Miguel Fernandez", "Rosa Linda Aquino", "Jose Antonio Ramos",
    "Luz Elena Torres", "Roberto Bautista", "Lourdes Cruz",
    "Eduardo Villanueva", "Carmela Dizon", "Rodrigo Mendoza",
    "Teresita Flores", "Alfredo Soriano", "Natividad Lim", "Danilo Pascual",
    "Gloria Manalo", "Ernesto Castillo", "Maribel Navarro",
    "Simplicio Aguilar", "Corazon Dela Rosa", "Victorino Padilla",
    "Analiza Reyes", "Marcelo Santos", "Rowena Gutierrez",
    "Bernardo Ocampo", "Felicidad Salazar", "Renato Domingo",
    "Imelda Concepcion",
})

RESULTS: list[dict] = []


def record(status: str, name: str, detail: str = "", hint: str = "") -> None:
    RESULTS.append({"status": status, "name": name, "detail": detail, "hint": hint})


def check(ok: bool, name: str, detail: str = "", hint: str = "") -> bool:
    record("PASS" if ok else "FAIL", name, detail, hint)
    return bool(ok)


def warn(name: str, detail: str = "", hint: str = "") -> None:
    record("WARN", name, detail, hint)


def info(name: str, detail: str = "") -> None:
    record("INFO", name, detail)


def defaults() -> tuple[Path, Path, Path]:
    db = Path(os.environ.get("THREASENSE_DB_PATH")
              or (BASE_DIR / "instance" / "threaSense.db"))
    backups = Path(os.environ.get("THREASENSE_BACKUP_DIR") or (BASE_DIR / "backups"))
    explicit = os.environ.get("THREASENSE_SECRETS_FILE")
    if explicit:
        secrets_file = Path(explicit).expanduser()
    elif os.name == "nt" and os.environ.get("PROGRAMDATA"):
        secrets_file = Path(os.environ["PROGRAMDATA"]) / "ThreaSense" / "secrets.env"
    else:
        secrets_file = BASE_DIR / "instance" / "secrets.env"
    return db, backups, secrets_file


def read_secret_file(path: Path) -> dict:
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            values[key] = value
    return values


def load_fernet(secrets_file: Path):
    key = (os.environ.get("ENCRYPTION_KEY") or "").strip()
    if not key:
        key = read_secret_file(secrets_file).get("ENCRYPTION_KEY", "")
    if not key or Fernet is None:
        return None
    try:
        return Fernet(key.encode("utf-8"))
    except (TypeError, ValueError):
        return None


def decrypt(fernet, value: str | None) -> str | None:
    if not value:
        return ""
    if not value.startswith("gAAAA"):
        return value  # legacy plaintext, not a Fernet token
    try:
        return fernet.decrypt(value.encode("utf-8")).decode("utf-8")
    except Exception:
        return None


def ro_connect(path: Path) -> sqlite3.Connection:
    uri = f"{path.resolve().as_uri()}?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only=ON")
    return con


def table_exists(con: sqlite3.Connection, table: str) -> bool:
    return con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone() is not None


def counts(con: sqlite3.Connection) -> dict[str, int]:
    result = {}
    for table in TABLES:
        if table_exists(con, table):
            result[table] = con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
    return result


def default_password_users(con: sqlite3.Connection) -> list[str]:
    if check_password_hash is None or not table_exists(con, "user"):
        return []
    found = []
    for row in con.execute("SELECT username, password FROM user").fetchall():
        password_hash = row["password"] or ""
        for candidate in LEGACY_PASSWORDS:
            try:
                if check_password_hash(password_hash, candidate):
                    found.append(f"{row['username']}={candidate}")
                    break
            except Exception:
                continue
    return found


def demo_names_found(con: sqlite3.Connection, fernet) -> tuple[int, list[str]]:
    if fernet is None or not table_exists(con, "resident"):
        return 0, []
    hits: list[str] = []
    for row in con.execute("SELECT full_name FROM resident WHERE full_name IS NOT NULL"):
        name = decrypt(fernet, row["full_name"])
        if name in DEMO_NAMES:
            hits.append(name)
    return len(hits), hits


def plaintext_pii(con: sqlite3.Connection, fernet) -> int:
    """Count sampled PII values that are readable without the key."""
    if not table_exists(con, "resident"):
        return 0
    readable = 0
    for row in con.execute(
        "SELECT full_name, contact FROM resident "
        "WHERE full_name IS NOT NULL LIMIT 20"
    ):
        for value in (row["full_name"], row["contact"]):
            if not value:
                continue
            if not value.startswith("gAAAA") and re.search(r"[A-Za-z]", value):
                readable += 1
            elif value.startswith("gAAAA") and fernet is not None:
                if decrypt(fernet, value) is None:
                    readable += 1  # ciphertext, but the configured key cannot read it
    return readable


def latest_password_change(con: sqlite3.Connection) -> datetime | None:
    if not table_exists(con, "audit_log"):
        return None
    row = con.execute(
        "SELECT MAX(timestamp) FROM audit_log "
        "WHERE action='EDIT_USER' AND details LIKE '%password changed%'"
    ).fetchone()
    if not row or not row[0]:
        return None
    try:
        value = datetime.fromisoformat(str(row[0]))
    except ValueError:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def mtime_utc(path: Path) -> datetime:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


def check_database(db: Path, fernet) -> None:
    print("\n--- live database --------------------------------------------------")
    if not check(db.exists(), "database file exists", str(db),
                 "Run START.bat once to create it, or pass --db."):
        return
    try:
        con = ro_connect(db)
    except sqlite3.Error as exc:
        check(False, "database opens read-only", str(exc),
              "Check file permissions; preflight never writes to the database.")
        return
    try:
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        check(integrity == "ok", "database integrity_check", integrity)

        fk_issues = con.execute("PRAGMA foreign_key_check").fetchall()
        check(not fk_issues, "database foreign keys", f"{len(fk_issues)} issue(s)")

        table_counts = counts(con)
        info("row counts", ", ".join(f"{k}={v}" for k, v in table_counts.items()))

        if table_exists(con, "user"):
            active = con.execute(
                "SELECT COUNT(*) FROM user WHERE is_active=1").fetchone()[0]
            check(active >= 1, "at least one active account", f"{active} active")
        else:
            check(False, "at least one active account", "user table missing")

        bad_passwords = default_password_users(con)
        check(not bad_passwords, "no account still uses a legacy default password",
              ", ".join(bad_passwords) or "none",
              "Sign in as Captain and change every remaining default password.")

        if fernet is None:
            warn("demo-data check skipped", "ENCRYPTION_KEY not available",
                 "Point --secrets at the deployment secrets file.")
        else:
            demo_count, demo_hits = demo_names_found(con, fernet)
            check(demo_count < 3, "no demo residents in the live database",
                  f"{demo_count} demo name(s)" + (f": {', '.join(demo_hits[:3])}" if demo_hits else ""),
                  "Remove the sample residents/incidents before turnover, or start "
                  "from a clean database (THREASENSE_SEED_DEMO is off by default).")

            readable = plaintext_pii(con, fernet)
            check(readable == 0, "resident PII is encrypted at rest",
                  f"{readable} readable/mismatched value(s) in the sample",
                  "Restore the original ENCRYPTION_KEY; do not generate a new one over existing data.")
    finally:
        con.close()


def check_secrets(secrets_file: Path) -> None:
    print("\n--- secrets and key handling --------------------------------------")
    exists = check(secrets_file.exists(), "secrets file exists", str(secrets_file),
                   "Start the app once to generate it, or restore the deployment copy. "
                   "Losing ENCRYPTION_KEY makes encrypted records unrecoverable.")
    if not exists:
        return

    values = read_secret_file(secrets_file)
    check(bool(values.get("SECRET_KEY")), "SECRET_KEY present",
          f"{len(values.get('SECRET_KEY', ''))} chars")
    check(bool(values.get("ENCRYPTION_KEY")), "ENCRYPTION_KEY present",
          f"{len(values.get('ENCRYPTION_KEY', ''))} chars")
    if values.get("ENCRYPTION_KEY") and Fernet is not None:
        try:
            Fernet(values["ENCRYPTION_KEY"].encode("utf-8"))
            check(True, "ENCRYPTION_KEY is a valid Fernet key")
        except (TypeError, ValueError) as exc:
            check(False, "ENCRYPTION_KEY is a valid Fernet key", str(exc))

    try:
        inside_install = secrets_file.resolve().is_relative_to(BASE_DIR.resolve())
    except AttributeError:  # Python < 3.9
        inside_install = str(secrets_file.resolve()).startswith(str(BASE_DIR.resolve()))
    if inside_install:
        warn("secrets file is inside the install folder", str(secrets_file),
             "Prefer %PROGRAMDATA%\\ThreaSense\\secrets.env and exclude instance/ "
             "when copying the app.")
    else:
        check(True, "secrets file is outside the install folder", str(secrets_file))

    legacy = BASE_DIR / "instance" / ".dev_fernet.key"
    check(not legacy.exists(), "legacy .dev_fernet.key removed",
          str(legacy) if legacy.exists() else "absent",
          "Move it into secrets.env, then delete it; never ship it with the app.")

    if os.name == "nt":
        try:
            acl = subprocess.run(
                ["icacls", str(secrets_file)],
                capture_output=True, text=True, timeout=15,
            ).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            warn("could not read secrets file ACL", str(exc))
            return
        broad = [
            token for token in (
                "Everyone", "BUILTIN\\Users", "Authenticated Users",
                "*S-1-1-0", "*S-1-5-32-545", "*S-1-5-11",
            )
            if token.lower() in acl.lower()
        ]
        check(not broad, "secrets ACL excludes broad groups",
              ", ".join(broad) or "only owner/Administrators/SYSTEM",
              "Run harden_deploy.ps1 -Apply on the deployment machine.")
    else:
        mode = stat.S_IMODE(secrets_file.stat().st_mode)
        check(mode & 0o077 == 0, "secrets file is not group/world accessible",
              oct(mode), "chmod 600 the secrets file.")


def check_backups(backups_dir: Path, fernet, latest_change: datetime | None) -> None:
    print("\n--- backup snapshots ----------------------------------------------")
    snapshots = sorted(backups_dir.glob("*.db")) if backups_dir.exists() else []
    if not snapshots:
        check(False, "at least one verified backup exists", str(backups_dir),
              "Run: python backup.py  — then store a copy off the barangay PC.")
        return

    check(True, "backup snapshots found", f"{len(snapshots)} in {backups_dir}")
    newest = max(snapshots, key=lambda p: p.stat().st_mtime)
    age_days = (datetime.now(timezone.utc) - mtime_utc(newest)).total_seconds() / 86400
    if age_days > 7:
        warn("newest backup is older than 7 days", f"{age_days:.1f} days: {newest.name}",
             "Schedule python backup.py (Task Scheduler) and copy snapshots off-box.")
    else:
        check(True, "newest backup is recent", f"{age_days:.1f} days: {newest.name}")

    try:
        inside_install = backups_dir.resolve().is_relative_to(BASE_DIR.resolve())
    except AttributeError:
        inside_install = str(backups_dir.resolve()).startswith(str(BASE_DIR.resolve()))
    if inside_install:
        warn("backups are inside the install folder", str(backups_dir),
             "Exclude backups/ when copying the app, and keep an encrypted copy off-box.")

    default_hits: list[str] = []
    demo_hits: list[str] = []
    corrupt: list[str] = []
    for snapshot in snapshots:
        try:
            con = ro_connect(snapshot)
            try:
                integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
                if integrity != "ok":
                    corrupt.append(f"{snapshot.name}: {integrity}")
                    continue
                if default_password_users(con):
                    default_hits.append(snapshot.name)
                if fernet is not None:
                    found, _ = demo_names_found(con, fernet)
                    if found >= 3:
                        demo_hits.append(snapshot.name)
            finally:
                con.close()
        except sqlite3.Error as exc:
            corrupt.append(f"{snapshot.name}: {exc}")

    check(not corrupt, "all backups pass integrity_check",
          f"{len(corrupt)} bad: {', '.join(corrupt[:3])}" if corrupt else f"{len(snapshots)} checked")
    check(not default_hits, "no backup contains a legacy default password",
          f"{len(default_hits)} backup(s), e.g. {', '.join(default_hits[:3])}" if default_hits else "none",
          "Delete or quarantine pre-rotation backups; restoring one re-introduces admin123/sec123.")
    if fernet is not None:
        check(not demo_hits, "no backup contains demo residents",
              f"{len(demo_hits)} backup(s), e.g. {', '.join(demo_hits[:3])}" if demo_hits else "none",
              "Keep demo snapshots out of the turnover set.")

    warn("backup snapshots are plain SQLite files",
         "PII columns are encrypted, but password hashes and audit metadata are not",
         "Store backups on a BitLocker volume or wrap them in an AES-256 archive "
         "(7-Zip -p -mhe=on).")

    if latest_change is not None:
        if mtime_utc(newest) < latest_change:
            check(False, "backup taken after the last password change",
                  f"newest={newest.name} ({mtime_utc(newest):%Y-%m-%d %H:%M} UTC) "
                  f"older than change ({latest_change:%Y-%m-%d %H:%M} UTC)",
                  "Run python backup.py now, verify the snapshot, then remove the old ones.")
        else:
            check(True, "backup taken after the last password change",
                  f"{newest.name} is newer than {latest_change:%Y-%m-%d %H:%M} UTC")


def check_runtime() -> None:
    print("\n--- runtime and network exposure ----------------------------------")
    debug_vars = {key: os.environ.get(key) for key in
                  ("FLASK_DEBUG", "THREASENSE_DEBUG", "WERKZEUG_DEBUG_PIN")}
    enabled = [f"{k}={v}" for k, v in debug_vars.items()
               if v and v.strip().lower() not in ("0", "false", "no", "off")]
    check(not enabled, "debug mode is off", ", ".join(enabled) or "not enabled",
          "Unset FLASK_DEBUG/THREASENSE_DEBUG before turnover; debug pages leak source and state.")

    host = (os.environ.get("THREASENSE_HOST") or "0.0.0.0").strip()
    https = os.environ.get("THREASENSE_HTTPS") == "1"
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if loopback:
        check(True, "listener is loopback-only", host)
    elif https:
        check(True, "LAN listener has THREASENSE_HTTPS=1", host,
              "Terminate TLS at a reverse proxy and keep the proxy patched.")
    else:
        warn("LAN listener serves plain HTTP", f"{host}:{os.environ.get('THREASENSE_PORT', '5000')}",
             "Put the app behind a TLS reverse proxy and set THREASENSE_HTTPS=1, "
             "or restrict the Windows Firewall rule to trusted staff devices.")

    info("HSTS", "enabled only when THREASENSE_HTTPS=1")
    info("session timeout", os.environ.get("THREASENSE_SESSION_MINUTES", "30") + " minutes")


def check_repo_hygiene() -> None:
    print("\n--- source and dependency hygiene ---------------------------------")
    gitignore = BASE_DIR / ".gitignore"
    if check(gitignore.exists(), ".gitignore present", str(gitignore)):
        body = gitignore.read_text(encoding="utf-8", errors="replace")
        missing = [item for item in ("instance/", "backups/", "*.db", "*.env", "*.key")
                   if item not in body]
        check(not missing, ".gitignore covers data, backups, secrets",
              ", ".join(missing) or "instance/, backups/, *.db, *.env, *.key")

    try:
        tracked = subprocess.run(
            ["git", "-C", str(BASE_DIR), "ls-files"],
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        tracked = None
    if tracked is not None and tracked.returncode == 0:
        sensitive = [
            line for line in tracked.stdout.splitlines()
            if (line.endswith((".db", ".db-wal", ".db-shm", ".env", ".key"))
                or line.startswith("backups/") or line.startswith("instance/"))
        ]
        check(not sensitive, "no database, secrets or backups tracked by git",
              ", ".join(sensitive[:5]) or "none",
              "git rm --cached the file and rotate any exposed password/key.")
    else:
        warn("git check skipped", "not a git checkout or git not available")

    app_source = (BASE_DIR / "app.py")
    if app_source.exists():
        source = app_source.read_text(encoding="utf-8", errors="replace")
        hardcoded = []
        for password in LEGACY_PASSWORDS:
            patterns = (
                rf"password\s*=\s*['\"]{re.escape(password)}['\"]",
                rf"generate_password_hash\(\s*['\"]{re.escape(password)}['\"]",
            )
            if any(re.search(pattern, source) for pattern in patterns):
                hardcoded.append(password)
        check(not hardcoded, "app.py has no hardcoded default password",
              ", ".join(hardcoded) or "none",
              "Never seed a known password; use THREASENSE_ADMIN_PASSWORD or a random first-run value.")

    requirements = BASE_DIR / "requirements.txt"
    if requirements.exists():
        unpinned = []
        for raw in requirements.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(("-", "git+")):
                continue
            if "==" not in line:
                unpinned.append(line)
        check(not unpinned, "requirements.txt is fully pinned",
              ", ".join(unpinned[:5]) or "all pinned",
              "Pin versions so a rebuild on the barangay PC is reproducible.")


def main() -> int:
    db_default, backups_default, secrets_default = defaults()
    parser = argparse.ArgumentParser(
        description="Read-only deployment preflight for ThreaSense.")
    parser.add_argument("--db", type=Path, default=db_default)
    parser.add_argument("--backups", type=Path, default=backups_default)
    parser.add_argument("--secrets", type=Path, default=secrets_default)
    parser.add_argument("--skip-backups", action="store_true",
                        help="do not scan backup snapshots")
    parser.add_argument("--strict", action="store_true",
                        help="treat WARN findings as failures")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args()

    if not args.json:
        print("=" * 72)
        print(" ThreaSense deployment preflight (read-only)")
        print(f" database : {args.db}")
        print(f" backups  : {args.backups}")
        print(f" secrets  : {args.secrets}")
        print("=" * 72)

    try:
        fernet = load_fernet(args.secrets)
        check_database(args.db, fernet)
        check_secrets(args.secrets)

        latest_change = None
        if args.db.exists():
            try:
                con = ro_connect(args.db)
                try:
                    latest_change = latest_password_change(con)
                finally:
                    con.close()
            except sqlite3.Error:
                pass
        if args.skip_backups:
            info("backup scan skipped", "--skip-backups")
        else:
            check_backups(args.backups, fernet, latest_change)
        check_runtime()
        check_repo_hygiene()
    except Exception as exc:  # noqa: BLE001 - CLI must report harness failures
        harness_error = True
        record("FAIL", "preflight harness", f"{type(exc).__name__}: {exc}",
               "Fix the harness error before trusting the result.")
        if not args.json:
            import traceback
            traceback.print_exc(limit=3)
    else:
        harness_error = False

    failures = [r for r in RESULTS if r["status"] == "FAIL"]
    warnings = [r for r in RESULTS if r["status"] == "WARN"]

    if args.json:
        print(json.dumps({
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "database": str(args.db),
            "backups": str(args.backups),
            "secrets": str(args.secrets),
            "summary": {
                "pass": sum(r["status"] == "PASS" for r in RESULTS),
                "warn": len(warnings),
                "fail": len(failures),
                "info": sum(r["status"] == "INFO" for r in RESULTS),
            },
            "results": RESULTS,
        }, indent=2))
    else:
        print("\n" + "=" * 72)
        for result in RESULTS:
            if result["status"] in ("PASS", "INFO"):
                continue
            print(f"  [{result['status']}] {result['name']}")
            if result["detail"]:
                print(f"         {result['detail']}")
            if result["hint"]:
                print(f"         -> {result['hint']}")
        passed = sum(r["status"] == "PASS" for r in RESULTS)
        infos = sum(r["status"] == "INFO" for r in RESULTS)
        print(f"\n  {passed} PASS, {len(warnings)} WARN, {len(failures)} FAIL, {infos} INFO")
        if failures:
            print("  RESULT: NOT READY — fix the FAIL findings above.")
        elif warnings and args.strict:
            print("  RESULT: NOT READY under --strict — review the WARN findings above.")
        elif warnings:
            print("  RESULT: READY with warnings — review before turnover.")
        else:
            print("  RESULT: READY for turnover.")
        print("=" * 72)

    if harness_error:
        return 2
    if failures:
        return 1
    if warnings and args.strict:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
