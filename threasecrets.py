"""Secret handling for ThreaSense.

No key is ever stored in source code. Both keys are resolved in this order:

1. Environment variables ``SECRET_KEY`` and ``ENCRYPTION_KEY``.
2. A secrets file (``KEY=VALUE`` lines, ``#`` comments allowed):
   - ``THREASENSE_SECRETS_FILE`` if set, else
   - ``%PROGRAMDATA%\\ThreaSense\\secrets.env`` on Windows, else
   - ``<instance dir>/secrets.env``.
3. First run only: a new secrets file is generated. The existing
   ``instance/.dev_fernet.key`` (if any) is carried over so records encrypted
   with the old key stay readable, then the legacy file is removed.

The generated file is locked down: NTFS ACL limited to the current account,
SYSTEM and Administrators, plus the read-only attribute so it cannot be edited
by accident from Explorer.

Set ``THREASENSE_ALLOW_SECRET_BOOTSTRAP=0`` on a hardened deployment to make a
missing secrets file a hard startup failure instead of an auto-generation.
"""

from __future__ import annotations

import getpass
import os
import secrets
import stat
import subprocess
import sys
from pathlib import Path

from cryptography.fernet import Fernet

SECRET_KEYS = ("SECRET_KEY", "ENCRYPTION_KEY")
_LEGACY_KEY_NAME = ".dev_fernet.key"


def _candidate_path(instance_dir: Path) -> Path:
    explicit = os.environ.get("THREASENSE_SECRETS_FILE")
    if explicit:
        return Path(explicit).expanduser()
    programdata = os.environ.get("PROGRAMDATA")
    if os.name == "nt" and programdata:
        return Path(programdata) / "ThreaSense" / "secrets.env"
    return instance_dir / "secrets.env"


def _read_env_file(path: Path) -> dict:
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


def _unlock(path: Path) -> None:
    """Clear the read-only attribute so an existing file can be replaced."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass


def lock_down(path: Path) -> None:
    """Restrict a secret file to the runtime account, SYSTEM and Administrators."""
    if os.name == "nt":
        user = os.environ.get("USERNAME") or getpass.getuser()
        try:
            subprocess.run(
                [
                    "icacls",
                    str(path),
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-18:F",  # SYSTEM
                    "*S-1-5-32-544:F",  # Administrators
                    f"{user}:F",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
        except OSError:
            pass
    try:
        os.chmod(path, stat.S_IREAD)
    except OSError:
        pass


def _write_env_file(path: Path, values: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        _unlock(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    body = [
        "# ThreaSense deployment secrets.",
        "# Generated automatically. Back this file up SEPARATELY from the database.",
        "# Losing ENCRYPTION_KEY makes every encrypted field unrecoverable.",
        "",
    ]
    body += [f"{key}={values[key]}" for key in SECRET_KEYS]
    tmp.write_text("\n".join(body) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    lock_down(path)


def _bootstrap(path: Path, values: dict, instance_dir: Path) -> dict:
    legacy_path = instance_dir / _LEGACY_KEY_NAME
    if not values.get("ENCRYPTION_KEY") and legacy_path.exists():
        values["ENCRYPTION_KEY"] = legacy_path.read_text(encoding="utf-8").strip()
    if not values.get("ENCRYPTION_KEY"):
        values["ENCRYPTION_KEY"] = Fernet.generate_key().decode("utf-8")
    if not values.get("SECRET_KEY"):
        values["SECRET_KEY"] = secrets.token_urlsafe(48)

    target = path
    try:
        _write_env_file(target, values)
    except OSError:
        target = instance_dir / "secrets.env"
        _write_env_file(target, values)

    stored = _read_env_file(target)
    if stored.get("ENCRYPTION_KEY") != values["ENCRYPTION_KEY"]:
        raise SystemExit(
            f"[ThreaSense] Could not persist the encryption key to {target}. "
            "Refusing to start with a key that will not survive a restart."
        )

    if legacy_path.exists():
        try:
            legacy_path.unlink()
            print(f"[ThreaSense] Legacy key migrated into {target} and removed from the project folder.")
        except OSError:
            print(f"[ThreaSense] WARNING: could not remove legacy key {legacy_path}.")

    print(f"[ThreaSense] Secrets generated at: {target}")
    print("[ThreaSense] Back this file up separately from the database (USB + printed copy).")
    return values


def load_secrets(instance_dir: Path) -> dict:
    path = _candidate_path(instance_dir)
    values = _read_env_file(path)

    for key in SECRET_KEYS:
        env_value = os.environ.get(key)
        if env_value:
            values[key] = env_value.strip()

    missing = [key for key in SECRET_KEYS if not values.get(key)]
    if missing:
        if os.environ.get("THREASENSE_ALLOW_SECRET_BOOTSTRAP", "1") == "0":
            raise SystemExit(
                "[ThreaSense] Missing secret(s): "
                + ", ".join(missing)
                + f". Provision them in {path} or the environment before starting."
            )
        values = _bootstrap(path, values, instance_dir)

    try:
        Fernet(values["ENCRYPTION_KEY"].encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise SystemExit(
            "[ThreaSense] ENCRYPTION_KEY is not a valid Fernet key. "
            "Restore the original key from backup; do not generate a new one over existing data."
        ) from exc

    return {key: values[key] for key in SECRET_KEYS}


def secrets_path(instance_dir: Path) -> Path:
    return _candidate_path(instance_dir)


if __name__ == "__main__":
    instance = Path(os.environ.get("THREASENSE_INSTANCE_DIR") or (Path(__file__).resolve().parent / "instance"))
    loaded = load_secrets(instance)
    print("Secrets OK. Locations and lengths only:")
    for key in SECRET_KEYS:
        print(f"  {key}: {len(loaded[key])} chars")
    sys.exit(0)
