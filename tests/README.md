# Test harnesses

All harnesses run from the repository root and use a throwaway copy of the
database, so the live `instance/threaSense.db` is never modified.

| Harness | What it covers |
|---|---|
| `smoke_test.py` | End-to-end routes, roles, CRUD, CSV/PDF, forecasting card |
| `security_test.py` | Authentication, authorization, CSRF, injection, headers, encryption |
| `redteam_test.py` | Offline adversarial regression suite |
| `forecasting_test.py` | Forecast model contract, fallbacks and privacy guardrails |
| `bundle_test.py` | Sealed collection bundle create/verify/unpack paths |

```powershell
python tests/smoke_test.py --verbose
```

Add `--verbose` to any harness to print every passing check.
