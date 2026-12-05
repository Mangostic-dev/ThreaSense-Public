"""Decrypt ThreaSense fields into readable CSV files.

The running app decrypts these fields automatically. Use this script only when
you need a plaintext export directly from the SQLite database.

Usage (from the app folder):
    python decrypt_export.py
    python decrypt_export.py --out D:\\ThreaSense_Export

The key is read from, in order:
    1. --secrets PATH
    2. THREASENSE_SECRETS_FILE
    3. %PROGRAMDATA%\\ThreaSense\\secrets.env   (Windows)
    4. instance\\secrets.env

The database is read from, in order:
    1. --db PATH
    2. THREASENSE_DB_PATH
    3. THREASENSE_INSTANCE_DIR\\threaSense.db
    4. instance\\threaSense.db

Output: decrypted_export\\incidents.csv and decrypted_export\\residents.csv

WARNING: the output files contain PLAINTEXT personal data. Store them on a
protected drive and delete them when you are done.
"""

from __future__ import annotations

import argparse
import csv
import os
import sqlite3
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

BASE = Path(__file__).resolve().parents[1]

ENCRYPTED_COLUMNS = {
    "description", "complainant", "complainant_address", "complainant_contact",
    "respondent", "location", "responder",
    "full_name", "contact", "address",
}

EXPORTS = {
    "incidents": (
        "incident",
        [
            "id", "blotter_no", "incident_type", "description", "complainant",
            "complainant_address", "complainant_contact",
            "respondent", "location", "responder", "zone", "incident_date",
            "status", "severity", "created_at", "resolved_at",
        ],
    ),
    "residents": (
        "resident",
        [
            "id", "full_name", "birthday", "gender", "civil_status", "contact",
            "address", "purok", "is_household_head", "status", "created_at",
            "household_head_id",
        ],
    ),
}


def default_secrets_path() -> Path:
    explicit = os.environ.get("THREASENSE_SECRETS_FILE")
    if explicit:
        return Path(explicit).expanduser()
    programdata = os.environ.get("PROGRAMDATA")
    if os.name == "nt" and programdata:
        return Path(programdata) / "ThreaSense" / "secrets.env"
    return BASE / "instance" / "secrets.env"


def default_db_path() -> Path:
    explicit = os.environ.get("THREASENSE_DB_PATH")
    if explicit:
        return Path(explicit)
    instance = os.environ.get("THREASENSE_INSTANCE_DIR")
    return (Path(instance) if instance else BASE / "instance") / "threaSense.db"


def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def decrypt_value(value, fernet: Fernet) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or value == "":
        return value or ""
    try:
        return fernet.decrypt(value.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        # Older rows may be plaintext; keep them readable.
        return value


def csv_safe(value) -> str:
    """Prevent spreadsheet formula injection in plaintext exports."""
    text_value = "" if value is None else str(value)
    if text_value and text_value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text_value
    return text_value


def main() -> int:
    parser = argparse.ArgumentParser(description="Decrypt ThreaSense database fields to CSV.")
    parser.add_argument("--db", type=Path, default=None, help="path to threaSense.db")
    parser.add_argument("--secrets", type=Path, default=None, help="path to secrets.env")
    parser.add_argument("--out", type=Path, default=None, help="output folder")
    args = parser.parse_args()

    secrets_path = args.secrets or default_secrets_path()
    db_path = args.db or default_db_path()
    out_dir = args.out or (BASE / "decrypted_export")

    if not secrets_path.exists():
        print(f"[decrypt] Secrets file not found: {secrets_path}")
        print(r"          Copy secrets.env to %PROGRAMDATA%\ThreaSense\secrets.env")
        return 1
    if not db_path.exists():
        print(f"[decrypt] Database not found: {db_path}")
        return 1

    values = read_env_file(secrets_path)
    key = values.get("ENCRYPTION_KEY")
    if not key:
        print(f"[decrypt] ENCRYPTION_KEY is missing from {secrets_path}")
        return 1
    try:
        fernet = Fernet(key.encode("utf-8"))
    except (ValueError, TypeError):
        print("[decrypt] ENCRYPTION_KEY is not a valid Fernet key.")
        return 1

    con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()

    # Verify the key against an existing encrypted value before exporting.
    verified = False
    for table, column in (("incident", "complainant"), ("resident", "full_name")):
        try:
            row = cur.execute(
                f'SELECT "{column}" FROM "{table}" '
                f'WHERE "{column}" IS NOT NULL AND "{column}" != "" LIMIT 1'
            ).fetchone()
        except sqlite3.Error:
            continue
        if not row:
            continue
        try:
            fernet.decrypt(row[0].encode("utf-8"))
            verified = True
            break
        except Exception:
            pass

    if not verified:
        print("[decrypt] WARNING: could not verify the key against existing records.")
        print("          If the CSV contains long gAAAAA... values, the key is wrong.")

    out_dir.mkdir(parents=True, exist_ok=True)
    for name, (table, columns) in EXPORTS.items():
        col_sql = ", ".join(f'"{c}"' for c in columns)
        rows = cur.execute(f'SELECT {col_sql} FROM "{table}" ORDER BY id').fetchall()
        target = out_dir / f"{name}.csv"
        with target.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(columns)
            for row in rows:
                writer.writerow(
                    csv_safe(decrypt_value(row[c], fernet) if c in ENCRYPTED_COLUMNS
                             else ("" if row[c] is None else row[c]))
                    for c in columns
                )
        print(f"[decrypt] wrote {target} ({len(rows)} rows)")

    con.close()
    print("[decrypt] Done. These files contain PLAINTEXT personal data - protect them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
