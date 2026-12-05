# Operator tools

| Tool | Purpose |
|---|---|
| `preflight_deploy.py` | Read-only deployment readiness checks (`--strict`, `--json`) |
| `seed_full_records.py` | Back up, then seed or repair demo records |
| `collect_bundle.py` | Create, inspect, verify or unpack a passphrase-sealed bundle |
| `decrypt_export.py` | Export decrypted incident/resident fields to CSV |

```powershell
python tools/preflight_deploy.py --strict
```

Tools resolve the project root from their own location, so they can be run from
any working directory.
