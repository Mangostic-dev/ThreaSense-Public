"""Create and open passphrase-sealed ThreaSense collection bundles.

A bundle is one file that can be copied to a USB drive and opened on another
PC with the passphrase. It contains:

    threaSense.db    consistent VACUUM INTO snapshot (integrity-checked)
    secrets.env      the deployment secrets, so encrypted PII stays readable
    manifest.json    row counts, sizes, SHA-256 hashes, format version

The whole ZIP payload is encrypted with AES-256-GCM. The key is derived from
the passphrase with scrypt, so the passphrase is never stored in the file and
there is no dependency on 7-Zip or another external tool.

Usage (run from the app folder):

    python collect_bundle.py create
    python collect_bundle.py create --out E:\\ThreaSenseBundles
    python collect_bundle.py create --db D:\\data\\threaSense.db --no-secrets

    python collect_bundle.py inspect --bundle E:\\ThreaSenseBundles\\threaSense-bundle-....tsb
    python collect_bundle.py verify  --bundle ...
    python collect_bundle.py unpack  --bundle ... --out D:\\Restore\\2026-11

The passphrase is read from ``THREASENSE_BUNDLE_PASSPHRASE`` when that variable
is set (handy for scheduled tasks). Otherwise it is prompted for, twice on
``create`` so a typo cannot lock the bundle.

SECURITY: including ``secrets.env`` means the bundle holds both the lock and
the key. Keep the passphrase separate from the bundle, use a long phrase, and
store the file on an encrypted volume. ``--no-secrets`` creates a smaller
bundle that is still inspectable but whose encrypted fields cannot be read
without the original key.

Exit codes: 0 = OK, 1 = failure (nothing is half-written on failure).
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import backup
import threasecrets
MAGIC = b"TSB1"
FORMAT_VERSION = 1
SEALER = "scrypt-aesgcm-v1"
PASSPHRASE_ENV = "THREASENSE_BUNDLE_PASSPHRASE"
MIN_PASSPHRASE = 12
MAX_HEADER = 4096
MAX_PAYLOAD = 512 * 1024 * 1024
MAX_MEMBERS = 16

DEFAULT_KDF = {"name": "scrypt", "n": 2 ** 15, "r": 8, "p": 1}
TABLES = ("incident", "resident", "user", "audit_log")


class BundleError(Exception):
    """A user-facing failure; the CLI turns it into exit code 1."""


# ── helpers ───────────────────────────────────────────────────────────────────

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime) -> str:
    return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def default_db() -> Path:
    return backup.default_db()


def default_secrets() -> Path:
    return threasecrets.secrets_path(BASE / "instance")


def table_counts(db_path: Path) -> dict:
    try:
        return backup.counts(db_path)
    except sqlite3.Error as exc:
        raise BundleError(f"could not read table counts: {exc}") from exc


# ── payload ───────────────────────────────────────────────────────────────────

def _add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o600 << 16
    zf.writestr(info, data)


def build_payload(db_path: Path, secrets_path: Path | None, *, include_secrets: bool,
                  now: datetime | None = None) -> tuple[bytes, dict]:
    """Snapshot the database and return ``(zip_bytes, manifest)``."""
    if not db_path.exists():
        raise BundleError(f"database not found: {db_path}")
    if include_secrets and (secrets_path is None or not secrets_path.exists()):
        raise BundleError(
            f"secrets file not found: {secrets_path}\n"
            "Use --no-secrets only if you intentionally want a bundle whose "
            "encrypted fields cannot be read without the original key."
        )

    now = now or utcnow()
    with tempfile.TemporaryDirectory(prefix="threaSense-bundle-") as tmp:
        tmp_dir = Path(tmp)
        try:
            snapshot = backup.make_snapshot(db_path, tmp_dir)
            backup.verify(snapshot, db_path)
        except Exception as exc:  # noqa: BLE001 - report any snapshot failure
            raise BundleError(f"database snapshot failed: {exc}") from exc

        db_bytes = snapshot.stat().st_size
        db_hash = sha256_file(snapshot)
        counts = table_counts(snapshot)

        files = {
            "threaSense.db": {"bytes": db_bytes, "sha256": db_hash},
        }
        secrets_meta = None
        secret_bytes = b""
        if include_secrets and secrets_path is not None:
            secret_bytes = secrets_path.read_bytes()
            secrets_meta = {
                "file": "secrets.env",
                "bytes": len(secret_bytes),
                "sha256": sha256_bytes(secret_bytes),
            }
            files["secrets.env"] = {
                "bytes": len(secret_bytes),
                "sha256": secrets_meta["sha256"],
            }

        manifest = {
            "bundle_format": "TSB1",
            "bundle_version": FORMAT_VERSION,
            "sealer": SEALER,
            "created_at": iso(now),
            "database": {
                "file": "threaSense.db",
                "bytes": db_bytes,
                "sha256": db_hash,
                "tables": counts,
            },
            "secrets": secrets_meta,
            "files": files,
            "source": {
                "database": db_path.name,
                "secrets": secrets_path.name if secrets_meta else None,
            },
        }

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            _add_bytes(zf, "threaSense.db", snapshot.read_bytes())
            if secret_bytes:
                _add_bytes(zf, "secrets.env", secret_bytes)
            _add_bytes(zf, "manifest.json",
                       json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"))
        payload = buffer.getvalue()

    if len(payload) > MAX_PAYLOAD:
        raise BundleError(
            f"payload is {len(payload) / 1024 / 1024:.0f} MB, above the "
            f"{MAX_PAYLOAD // 1024 // 1024} MB single-file limit"
        )
    return payload, manifest


# ── sealing ───────────────────────────────────────────────────────────────────

def _derive_key(passphrase: str, salt: bytes, kdf: dict) -> bytes:
    if kdf.get("name") != "scrypt":
        raise BundleError(f"unsupported KDF: {kdf.get('name')!r}")
    try:
        n = int(kdf["n"])
        r = int(kdf["r"])
        p = int(kdf["p"])
    except (KeyError, TypeError, ValueError) as exc:
        raise BundleError("bundle header has invalid KDF parameters") from exc
    if n < 2 ** 12 or n > 2 ** 18 or n & (n - 1):
        raise BundleError("bundle header has an unsafe scrypt N value")
    if not 1 <= r <= 16 or not 1 <= p <= 4:
        raise BundleError("bundle header has unsafe scrypt r/p values")
    if n * r > 2 ** 21:
        raise BundleError("bundle header requests too much scrypt memory")
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def seal(payload: bytes, passphrase: str, *, kdf: dict | None = None,
         now: datetime | None = None) -> bytes:
    kdf = dict(kdf or DEFAULT_KDF)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_key(passphrase, salt, kdf)
    header = {
        "v": FORMAT_VERSION,
        "sealer": SEALER,
        "created_at": iso(now or utcnow()),
        "kdf": kdf,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, payload, header_bytes)
    return MAGIC + b"\n" + header_bytes + b"\n" + ciphertext


def parse_bundle(blob: bytes) -> tuple[dict, bytes, bytes]:
    if not blob.startswith(MAGIC + b"\n"):
        raise BundleError("not a ThreaSense bundle (bad magic)")
    first = len(MAGIC) + 1
    second = blob.find(b"\n", first)
    if second < 0 or second - first > MAX_HEADER:
        raise BundleError("bundle header is missing or too large")
    header_bytes = blob[first:second]
    ciphertext = blob[second + 1:]
    if not ciphertext:
        raise BundleError("bundle is truncated")
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError("bundle header is not valid JSON") from exc
    if header.get("v") != FORMAT_VERSION:
        raise BundleError(
            f"unsupported bundle version {header.get('v')!r}; this tool reads v{FORMAT_VERSION}"
        )
    if header.get("sealer") != SEALER:
        raise BundleError(f"unsupported sealer: {header.get('sealer')!r}")
    return header, header_bytes, ciphertext


def unseal(blob: bytes, passphrase: str) -> tuple[bytes, dict]:
    header, header_bytes, ciphertext = parse_bundle(blob)
    try:
        salt = base64.b64decode(header["salt"], validate=True)
        nonce = base64.b64decode(header["nonce"], validate=True)
    except (KeyError, ValueError) as exc:
        raise BundleError("bundle header has invalid salt/nonce") from exc
    if len(salt) < 16 or len(nonce) != 12:
        raise BundleError("bundle header has invalid salt/nonce")
    key = _derive_key(passphrase, salt, header.get("kdf") or {})
    try:
        payload = AESGCM(key).decrypt(nonce, ciphertext, header_bytes)
    except InvalidTag as exc:
        raise BundleError("wrong passphrase, or the bundle was modified") from exc
    return payload, header


# ── verification ──────────────────────────────────────────────────────────────

def _check_secret_key(db_path: Path, secrets_path: Path) -> str:
    """Return a human-readable key-match status, or raise on a mismatch."""
    values = {}
    for raw in secrets_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip('"').strip("'")
    key = values.get("ENCRYPTION_KEY")
    if not key:
        raise BundleError("secrets.env has no ENCRYPTION_KEY")
    try:
        fernet = Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise BundleError("secrets.env has an invalid ENCRYPTION_KEY") from exc

    checked = 0
    con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    try:
        for table, column in (("incident", "complainant"), ("resident", "full_name")):
            try:
                rows = con.execute(
                    f'SELECT "{column}" FROM "{table}" '
                    f'WHERE "{column}" IS NOT NULL AND "{column}" != "" LIMIT 5'
                ).fetchall()
            except sqlite3.Error:
                continue
            for (value,) in rows:
                if not isinstance(value, str):
                    continue
                if not value.startswith("gAAAAA"):
                    # Legacy plaintext row; nothing to verify for this value.
                    continue
                try:
                    fernet.decrypt(value.encode("utf-8"))
                    return "key matches the database"
                except (InvalidToken, ValueError):
                    checked += 1
    finally:
        con.close()
    if checked:
        raise BundleError(
            "secrets.env does not match the database: encrypted fields would "
            "stay unreadable after a restore"
        )
    return "no encrypted records to test"


def verify_payload(payload: bytes) -> dict:
    """Check the zip, every file hash, database integrity, and key match."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except zipfile.BadZipFile as exc:
        raise BundleError("bundle payload is not a valid ZIP archive") from exc

    members = archive.infolist()
    if len(members) > MAX_MEMBERS:
        raise BundleError(
            f"bundle payload has {len(members)} members, above the {MAX_MEMBERS} limit"
        )
    total = 0
    for info in members:
        if info.file_size > MAX_PAYLOAD:
            raise BundleError(
                f"{info.filename} expands beyond the "
                f"{MAX_PAYLOAD // 1024 // 1024} MB limit"
            )
        total += info.file_size
    if total > MAX_PAYLOAD:
        raise BundleError(
            f"bundle expands to {total / 1024 / 1024:.0f} MB, above the "
            f"{MAX_PAYLOAD // 1024 // 1024} MB limit"
        )

    names = set(archive.namelist())
    for required in ("threaSense.db", "manifest.json"):
        if required not in names:
            raise BundleError(f"bundle payload is missing {required}")
    try:
        manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError("bundle manifest is unreadable") from exc

    for name, meta in (manifest.get("files") or {}).items():
        if name not in names:
            raise BundleError(f"manifest lists {name}, but the archive is missing it")
        data = archive.read(name)
        if len(data) != int(meta.get("bytes", -1)):
            raise BundleError(f"{name} size does not match the manifest")
        if sha256_bytes(data) != meta.get("sha256"):
            raise BundleError(f"{name} failed its SHA-256 check")

    with tempfile.TemporaryDirectory(prefix="threaSense-verify-") as tmp:
        db_path = Path(tmp) / "threaSense.db"
        db_path.write_bytes(archive.read("threaSense.db"))
        con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
        try:
            result = con.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            con.close()
        if result != "ok":
            raise BundleError(f"database integrity_check failed: {result}")

        expected = (manifest.get("database") or {}).get("tables") or {}
        actual = table_counts(db_path)
        if expected and expected != actual:
            raise BundleError(f"row counts differ: manifest={expected} actual={actual}")

        if manifest.get("secrets"):
            if "secrets.env" not in names:
                raise BundleError("manifest lists secrets.env, but the archive is missing it")
            secrets_path = Path(tmp) / "secrets.env"
            secrets_path.write_bytes(archive.read("secrets.env"))
            manifest["key_check"] = _check_secret_key(db_path, secrets_path)
        else:
            manifest["key_check"] = "secrets not included"
    return manifest


# ── create / unpack ───────────────────────────────────────────────────────────

def _next_path(out_dir: Path, stamp: str) -> Path:
    target = out_dir / f"threaSense-bundle-{stamp}.tsb"
    counter = 1
    while target.exists():
        target = out_dir / f"threaSense-bundle-{stamp}-{counter}.tsb"
        counter += 1
    return target


def create_bundle(db_path: Path, secrets_path: Path | None, out_dir: Path,
                  passphrase: str, *, include_secrets: bool = True,
                  kdf: dict | None = None, now: datetime | None = None) -> tuple[Path, dict]:
    if len(passphrase) < MIN_PASSPHRASE:
        raise BundleError(
            f"passphrase must be at least {MIN_PASSPHRASE} characters; use a short sentence"
        )
    now = now or utcnow()
    payload, manifest = build_payload(
        db_path, secrets_path, include_secrets=include_secrets, now=now)
    verify_payload(payload)  # fail before writing anything to disk
    blob = seal(payload, passphrase, kdf=kdf, now=now)
    if unseal(blob, passphrase)[0] != payload:
        raise BundleError("sealed payload did not round-trip; refusing to write the bundle")

    out_dir.mkdir(parents=True, exist_ok=True)
    target = _next_path(out_dir, now.strftime("%Y%m%d_%H%M%S"))
    tmp_path = target.with_name(target.name + ".tmp")
    try:
        tmp_path.write_bytes(blob)
        os.replace(tmp_path, target)
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass

    # Re-open what was written so a bad disk cannot pass silently.
    verified = verify_payload(unseal(target.read_bytes(), passphrase)[0])
    return target, verified


def unpack_bundle(bundle_path: Path, out_dir: Path, passphrase: str,
                  *, force: bool = False) -> tuple[Path, dict, bytes]:
    if not bundle_path.exists():
        raise BundleError(f"bundle not found: {bundle_path}")
    payload, _header = unseal(bundle_path.read_bytes(), passphrase)
    manifest = verify_payload(payload)

    if out_dir.exists() and any(out_dir.iterdir()) and not force:
        raise BundleError(f"output folder is not empty: {out_dir} (use --force to overwrite)")
    out_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        for name in ("threaSense.db", "secrets.env"):
            if name in archive.namelist():
                (out_dir / name).write_bytes(archive.read(name))
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return out_dir, manifest, payload


# ── CLI ───────────────────────────────────────────────────────────────────────

def resolve_passphrase(confirm: bool) -> str:
    value = os.environ.get(PASSPHRASE_ENV)
    if value is not None:
        if confirm and len(value) < MIN_PASSPHRASE:
            raise BundleError(
                f"{PASSPHRASE_ENV} must be at least {MIN_PASSPHRASE} characters"
            )
        return value
    if not sys.stdin.isatty():
        raise BundleError(
            f"no terminal for a passphrase; set {PASSPHRASE_ENV} for non-interactive use"
        )
    first = getpass.getpass("Bundle passphrase: ")
    if confirm:
        second = getpass.getpass("Repeat passphrase: ")
        if first != second:
            raise BundleError("passphrases do not match")
    return first


def _print_manifest(manifest: dict) -> None:
    db = manifest.get("database") or {}
    print(f"  created:   {manifest.get('created_at')}")
    print(f"  database:  {db.get('bytes', 0) / 1024:.1f} KB  sha256 {db.get('sha256')}")
    print(f"  rows:      {db.get('tables')}")
    secrets = manifest.get("secrets")
    print(f"  secrets:   {'included' if secrets else 'not included'}")
    print(f"  key check: {manifest.get('key_check', 'not run')}")


def cmd_create(args) -> int:
    passphrase = resolve_passphrase(confirm=True)
    path, manifest = create_bundle(
        args.db, args.secrets, args.out, passphrase,
        include_secrets=not args.no_secrets,
    )
    print(f"[bundle] OK  {path}")
    print(f"[bundle] size {path.stat().st_size / 1024:.1f} KB  sha256 {sha256_file(path)}")
    _print_manifest(manifest)
    if manifest.get("secrets"):
        print("[bundle] This file contains the encryption key. Keep the passphrase separate.")
    print("[bundle] Rehearse `unpack` on another PC before relying on it.")
    return 0


def cmd_inspect(args) -> int:
    payload, header = unseal(args.bundle.read_bytes(), resolve_passphrase(confirm=False))
    manifest = verify_payload(payload)
    print(f"[bundle] sealed with {header.get('sealer')} at {header.get('created_at')}")
    _print_manifest(manifest)
    return 0


def cmd_verify(args) -> int:
    payload, _header = unseal(args.bundle.read_bytes(), resolve_passphrase(confirm=False))
    manifest = verify_payload(payload)
    print("[bundle] VERIFIED: hashes, row counts, database integrity, and key match")
    _print_manifest(manifest)
    return 0


def cmd_unpack(args) -> int:
    out_dir, manifest, _payload = unpack_bundle(
        args.bundle, args.out, resolve_passphrase(confirm=False), force=args.force)
    print(f"[bundle] extracted to {out_dir}")
    _print_manifest(manifest)
    print("[bundle] Next steps:")
    print("  1. Stop ThreaSense before replacing a live database.")
    print("  2. Copy threaSense.db into the instance folder (remove -wal/-shm first).")
    print("  3. Put secrets.env in %PROGRAMDATA%\\ThreaSense\\ (or pass it with")
    print("     `python decrypt_export.py --secrets ...`).")
    print("  4. Run `python preflight_deploy.py` before starting the server.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create and open passphrase-sealed ThreaSense collection bundles.")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="snapshot the database and seal a bundle")
    create.add_argument("--db", type=Path, default=default_db())
    create.add_argument("--secrets", type=Path, default=default_secrets())
    create.add_argument("--out", type=Path, default=BASE / "bundles")
    create.add_argument("--no-secrets", action="store_true",
                        help="omit secrets.env (encrypted fields will need the original key)")
    create.set_defaults(func=cmd_create)

    for name, func, help_text in (
        ("inspect", cmd_inspect, "open a bundle and show its manifest"),
        ("verify", cmd_verify, "open and fully verify a bundle"),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("--bundle", type=Path, required=True)
        cmd.set_defaults(func=func)

    unpack = sub.add_parser("unpack", help="verify and extract a bundle")
    unpack.add_argument("--bundle", type=Path, required=True)
    unpack.add_argument("--out", type=Path, required=True)
    unpack.add_argument("--force", action="store_true",
                        help="extract into a non-empty folder")
    unpack.set_defaults(func=cmd_unpack)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except BundleError as exc:
        print(f"[bundle] FAILED: {exc}")
        return 1
    except OSError as exc:
        print(f"[bundle] FAILED: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
