"""Tests for passphrase-sealed collection bundles.

Builds a temporary ThreaSense-shaped database and secrets file, then exercises
creation, sealing, inspection, verification, unpacking, and the failure paths
(wrong passphrase, tampering, key mismatch, missing secrets).

Usage:
    python bundle_test.py            # compact PASS/FAIL report
    python bundle_test.py --verbose  # print every passing check

Exit code: 0 if no failures, 1 otherwise.
"""

from __future__ import annotations

import io
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from cryptography.fernet import Fernet

BASE = Path(__file__).resolve().parents[1]
for _path in (str(BASE), str(BASE / "tools")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import collect_bundle as cb

VERBOSE = "--verbose" in sys.argv
PASSPHRASE = "correct horse battery staple"
FAST_KDF = {"name": "scrypt", "n": 2 ** 12, "r": 8, "p": 1}
RESULTS: list[tuple[str, str, str]] = []


def check(name: str, condition: bool, detail: str = "") -> bool:
    status = "PASS" if condition else "FAIL"
    RESULTS.append((status, name, detail))
    if VERBOSE or not condition:
        print(f"  [{status}] {name}" + (f"  - {detail}" if detail else ""))
    return bool(condition)


def raises(fn, *args, contains: str = "", **kwargs) -> bool:
    try:
        fn(*args, **kwargs)
    except cb.BundleError as exc:
        return contains.lower() in str(exc).lower()
    except Exception:  # noqa: BLE001 - any other exception is a failed expectation
        return False
    return False


def make_fixture(root: Path, key: str | None = None) -> tuple[Path, Path, str]:
    key = key or Fernet.generate_key().decode("utf-8")
    fernet = Fernet(key.encode("utf-8"))
    db_path = root / "threaSense.db"
    con = sqlite3.connect(db_path)
    con.executescript(
        """
        CREATE TABLE incident (id INTEGER PRIMARY KEY, blotter_no TEXT, complainant TEXT);
        CREATE TABLE resident (id INTEGER PRIMARY KEY, full_name TEXT);
        CREATE TABLE user (id INTEGER PRIMARY KEY, username TEXT);
        CREATE TABLE audit_log (id INTEGER PRIMARY KEY, action TEXT);
        """
    )
    con.execute("INSERT INTO incident VALUES (1, 'BLT-2026-0001', ?)",
                (fernet.encrypt(b"Maria Santos").decode("utf-8"),))
    con.execute("INSERT INTO resident VALUES (1, ?)",
                (fernet.encrypt(b"Juan Dela Cruz").decode("utf-8"),))
    con.execute("INSERT INTO user VALUES (1, 'admin')")
    con.execute("INSERT INTO audit_log VALUES (1, 'login')")
    con.commit()
    con.close()

    secrets_path = root / "secrets.env"
    secrets_path.write_text(
        f"ENCRYPTION_KEY={key}\nSECRET_KEY=test-secret-key\n", encoding="utf-8")
    return db_path, secrets_path, key


def main() -> int:
    tmp_root = Path(tempfile.mkdtemp(prefix="tsb-test-"))
    try:
        db_path, secrets_path, key = make_fixture(tmp_root)
        out_dir = tmp_root / "bundles"

        # ── happy path ────────────────────────────────────────────────────
        bundle, manifest = cb.create_bundle(
            db_path, secrets_path, out_dir, PASSPHRASE, kdf=FAST_KDF)
        blob = bundle.read_bytes()
        check("bundle file exists", bundle.exists() and bundle.suffix == ".tsb")
        check("manifest counts", manifest["database"]["tables"] ==
              {"incident": 1, "resident": 1, "user": 1, "audit_log": 1},
              str(manifest["database"]["tables"]))
        check("manifest records the sealer", manifest.get("sealer") == cb.SEALER)
        check("manifest records a version", manifest.get("bundle_version") == 1)
        check("manifest lists secrets", bool(manifest.get("secrets")))
        check("key matches database", manifest.get("key_check") == "key matches the database",
              manifest.get("key_check", ""))

        # ── privacy: no plaintext PII or key material in the file ────────
        check("no complainant plaintext in bundle", b"Maria Santos" not in blob)
        check("no resident plaintext in bundle", b"Juan Dela Cruz" not in blob)
        check("no encryption key in bundle", key.encode() not in blob)
        check("no passphrase in bundle", PASSPHRASE.encode() not in blob)

        # ── unseal / wrong passphrase / tamper ───────────────────────────
        payload, header = cb.unseal(blob, PASSPHRASE)
        check("payload unseals", payload[:2] == b"PK", payload[:2].hex())
        check("header has scrypt parameters", header["kdf"]["name"] == "scrypt")
        check("wrong passphrase is rejected",
              raises(cb.unseal, blob, "this is not the passphrase"))
        tampered = bytearray(blob)
        tampered[-1] ^= 0x01
        check("tampered bundle is rejected",
              raises(cb.unseal, bytes(tampered), PASSPHRASE))

        # ── zip-level tamper: keep manifest, alter the DB bytes ──────────
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            members = {name: archive.read(name) for name in archive.namelist()}
        members["threaSense.db"] = members["threaSense.db"] + b"x"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        check("modified payload fails verification",
              raises(cb.verify_payload, buffer.getvalue(), contains="size"))

        # ── decompression-bomb and member-count guards ───────────────────
        bomb = io.BytesIO()
        with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("threaSense.db", b"\0" * (2 * 1024 * 1024))
            archive.writestr("manifest.json", b"{}")
        saved_limit = cb.MAX_PAYLOAD
        cb.MAX_PAYLOAD = 1024 * 1024
        try:
            check("oversized payload is rejected before extraction",
                  raises(cb.verify_payload, bomb.getvalue(), contains="limit"))
        finally:
            cb.MAX_PAYLOAD = saved_limit

        crowd = io.BytesIO()
        with zipfile.ZipFile(crowd, "w", zipfile.ZIP_DEFLATED) as archive:
            for index in range(cb.MAX_MEMBERS + 1):
                archive.writestr(f"f{index}.bin", b"x")
        check("excess archive members are rejected",
              raises(cb.verify_payload, crowd.getvalue(), contains="limit"))

        # ── unpack and re-check ──────────────────────────────────────────
        restored = tmp_root / "restore"
        out, restored_manifest, _ = cb.unpack_bundle(bundle, restored, PASSPHRASE)
        check("unpack writes the database", (restored / "threaSense.db").exists())
        check("unpack writes secrets", (restored / "secrets.env").exists())
        check("unpack writes the manifest", (restored / "manifest.json").exists())
        con = sqlite3.connect(restored / "threaSense.db")
        try:
            integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
            name = con.execute("SELECT full_name FROM resident").fetchone()[0]
        finally:
            con.close()
        check("restored database is intact", integrity == "ok", integrity)
        check("restored field decrypts with restored key",
              Fernet(key.encode()).decrypt(name.encode()).decode() == "Juan Dela Cruz")
        check("unpacked manifest keeps key check",
              restored_manifest.get("key_check") == "key matches the database")

        check("unpack refuses a non-empty folder",
              raises(cb.unpack_bundle, bundle, restored, PASSPHRASE, contains="not empty"))
        forced, _, _ = cb.unpack_bundle(bundle, restored, PASSPHRASE, force=True)
        check("--force overwrites safely", forced == restored)

        # ── no-secrets bundle ────────────────────────────────────────────
        no_secrets, no_manifest = cb.create_bundle(
            db_path, secrets_path, out_dir, PASSPHRASE,
            include_secrets=False, kdf=FAST_KDF)
        check("no-secrets bundle is created", no_secrets.exists())
        check("no-secrets manifest omits the key", no_manifest.get("secrets") is None)
        check("no-secrets key check is explicit",
              no_manifest.get("key_check") == "secrets not included")
        plain, _ = cb.unseal(no_secrets.read_bytes(), PASSPHRASE)
        with zipfile.ZipFile(io.BytesIO(plain)) as archive:
            check("no-secrets archive omits secrets.env",
                  "secrets.env" not in archive.namelist())

        # ── failure paths ────────────────────────────────────────────────
        check("short passphrase is rejected",
              raises(cb.create_bundle, db_path, secrets_path, out_dir, "short",
                     kdf=FAST_KDF, contains="at least"))
        check("missing secrets is rejected",
              raises(cb.create_bundle, db_path, tmp_root / "absent.env", out_dir,
                     PASSPHRASE, kdf=FAST_KDF, contains="secrets file not found"))

        other = tmp_root / "other"
        other.mkdir()
        other_db, other_secrets, _ = make_fixture(other)
        wrong_secrets = other / "wrong.env"
        wrong_secrets.write_text(
            f"ENCRYPTION_KEY={Fernet.generate_key().decode()}\nSECRET_KEY=x\n",
            encoding="utf-8")
        check("key/database mismatch is caught",
              raises(cb.create_bundle, other_db, wrong_secrets, tmp_root / "bad",
                     PASSPHRASE, kdf=FAST_KDF, contains="does not match"))

        check("random bytes are not a bundle",
              raises(cb.unseal, b"not a threaseSense bundle", PASSPHRASE,
                     contains="bad magic"))

        # ── CLI round trip (default KDF, env-var passphrase) ─────────────
        cli_out = tmp_root / "cli"
        env = dict(os.environ)
        env[cb.PASSPHRASE_ENV] = PASSPHRASE
        create = subprocess.run(
            [sys.executable, str(BASE / "tools" / "collect_bundle.py"), "create",
             "--db", str(db_path), "--secrets", str(secrets_path),
             "--out", str(cli_out)],
            capture_output=True, text=True, env=env, timeout=120)
        check("CLI create exits 0", create.returncode == 0, create.stdout + create.stderr)
        cli_bundles = sorted(cli_out.glob("*.tsb"))
        check("CLI create writes one bundle", len(cli_bundles) == 1,
              str([p.name for p in cli_bundles]))
        if cli_bundles:
            verify = subprocess.run(
                [sys.executable, str(BASE / "tools" / "collect_bundle.py"), "verify",
                 "--bundle", str(cli_bundles[0])],
                capture_output=True, text=True, env=env, timeout=120)
            check("CLI verify exits 0", verify.returncode == 0,
                  verify.stdout + verify.stderr)
            check("CLI verify reports success", "VERIFIED" in verify.stdout,
                  verify.stdout.strip()[-200:])

            cli_restore = tmp_root / "cli-restore"
            unpack = subprocess.run(
                [sys.executable, str(BASE / "tools" / "collect_bundle.py"), "unpack",
                 "--bundle", str(cli_bundles[0]), "--out", str(cli_restore)],
                capture_output=True, text=True, env=env, timeout=120)
            check("CLI unpack exits 0", unpack.returncode == 0,
                  unpack.stdout + unpack.stderr)
            check("CLI unpack restores the DB",
                  (cli_restore / "threaSense.db").exists())

            bad_env = dict(env)
            bad_env[cb.PASSPHRASE_ENV] = "definitely wrong passphrase"
            bad = subprocess.run(
                [sys.executable, str(BASE / "tools" / "collect_bundle.py"), "verify",
                 "--bundle", str(cli_bundles[0])],
                capture_output=True, text=True, env=bad_env, timeout=120)
            check("CLI wrong passphrase exits 1", bad.returncode == 1,
                  bad.stdout + bad.stderr)

    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    passed = sum(1 for status, _, _ in RESULTS if status == "PASS")
    failed = sum(1 for status, _, _ in RESULTS if status == "FAIL")
    print("\n" + "=" * 68)
    print(" BUNDLE TEST SUMMARY")
    print("=" * 68)
    print(f"  PASS: {passed}")
    print(f"  FAIL: {failed}")
    print(f"  total: {passed + failed}")
    if failed:
        print("\nFailures:")
        for status, name, detail in RESULTS:
            if status == "FAIL":
                print(f"  - {name}" + (f"  - {detail}" if detail else ""))
        return 1
    print("\nAll bundle checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
