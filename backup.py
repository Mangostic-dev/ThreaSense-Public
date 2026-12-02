"""Consistent SQLite snapshots for ThreaSense.

Uses ``VACUUM INTO`` so the copy is transactionally consistent even while the
server is running. Plain file copies of a live SQLite database (and of a WAL
database in particular) can be stale or corrupt.

Usage:
    python backup.py                     # default DB + default backups folder
    python backup.py --keep 45           # keep 45 snapshots
    python backup.py --db D:\\data\\threaSense.db --out E:\\ThreaSenseBackups

Exit code 0 = snapshot verified, 1 = failure (nothing rotated on failure).
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
TABLES = ("incident", "resident", "user", "audit_log")


def default_db() -> Path:
    return Path(
        os.environ.get("THREASENSE_DB_PATH")
        or Path(os.environ.get("THREASENSE_INSTANCE_DIR") or (BASE_DIR / "instance")) / "threaSense.db"
    )


def default_out() -> Path:
    return Path(os.environ.get("THREASENSE_BACKUP_DIR") or (BASE_DIR / "backups"))


def counts(path: Path) -> dict:
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    try:
        return {
            table: con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            for table in TABLES
        }
    finally:
        con.close()


def make_snapshot(db_path: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target = out_dir / f"threaSense-{stamp}.db"
    counter = 1
    while target.exists():
        target = out_dir / f"threaSense-{stamp}-{counter}.db"
        counter += 1

    con = sqlite3.connect(str(db_path), timeout=30)
    try:
        con.isolation_level = None
        con.execute("VACUUM INTO ?", (str(target),))
    finally:
        con.close()
    return target


def verify(snapshot: Path, source: Path) -> None:
    con = sqlite3.connect(f"file:{snapshot}?mode=ro", uri=True, timeout=30)
    try:
        result = con.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        con.close()
    if result != "ok":
        raise RuntimeError(f"integrity_check failed: {result}")

    source_counts, snapshot_counts = counts(source), counts(snapshot)
    if source_counts != snapshot_counts:
        raise RuntimeError(f"row count mismatch: source={source_counts} snapshot={snapshot_counts}")


def rotate(out_dir: Path, keep: int, newest: Path) -> list:
    snapshots = sorted(out_dir.glob("threaSense-*.db"))
    removed = []
    for old in snapshots[:-keep] if keep > 0 else []:
        if old == newest:
            continue
        try:
            old.unlink()
            removed.append(old)
        except OSError:
            pass
    return removed


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a verified ThreaSense database snapshot.")
    parser.add_argument("--db", type=Path, default=default_db())
    parser.add_argument("--out", type=Path, default=default_out())
    parser.add_argument("--keep", type=int, default=30, help="snapshots to retain (default 30)")
    args = parser.parse_args()

    if not args.db.exists():
        print(f"[backup] FAILED: database not found: {args.db}")
        return 1

    try:
        snapshot = make_snapshot(args.db, args.out)
        verify(snapshot, args.db)
        removed = rotate(args.out, args.keep, snapshot)
    except Exception as exc:  # noqa: BLE001 - CLI reports any failure
        print(f"[backup] FAILED: {exc}")
        return 1

    size_kb = snapshot.stat().st_size / 1024
    print(f"[backup] OK  {snapshot}  ({size_kb:.1f} KB)")
    print(f"[backup] rows {counts(snapshot)}")
    if removed:
        print(f"[backup] rotated out {len(removed)} old snapshot(s), keeping {args.keep}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
