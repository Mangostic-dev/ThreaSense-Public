# ThreaSense Forecasting — Model Card

**Model name:** ThreaSense Offline Threat Forecaster
**Version:** 1.1 (2026-11-16)
**Module:** `forecasting.py`
**Intended deployment:** one barangay PC, fully offline, no external API calls

---

## 1. Purpose

The model produces a **forecast for the month after the last complete month**
of incident history. For each purok it estimates incident volume and a
severity-weighted score. It supports patrol planning, case-review priorities,
and the “AI-Powered Threat Forecasting” objective of the project.

It is a **decision aid**, not a prediction that a specific crime will occur. It
never predicts individual people, never scores residents, and never outputs a
probability of victimisation.

### Intended use

- Rank puroks by expected incident pressure for the forecast month.
- Highlight a likely hotspot and a barangay-wide posture.
- Show model accuracy, baseline skill, a prediction range, and confidence next
  to the forecast so staff can judge it.
- Provide an auditable, explainable baseline for thesis defence and UAT.

### Not intended for

- Automated dispatch, arrest, or surveillance decisions.
- Individual risk scoring or watch-listing.
- Replacing field intelligence, community reporting, or officer judgement.
- Any use outside the barangay that supplied the training records.

---

## 2. Data

| Item | Detail |
|---|---|
| Source | Local SQLite database (`instance/threaSense.db`) |
| Fields read | `Incident.zone`, `Incident.severity`, `Incident.incident_date` (fallback `created_at`) |
| Fields deliberately excluded | Names, contacts, addresses, narratives, ages, responder, blotter number |
| Granularity | Purok × calendar month (Philippine time) |
| Target | Monthly incident count and severity-weighted score per purok |
| Training window | **Complete calendar months only** |
| Minimum history | 3 complete months and at least 8 purok-month rows |
| Minimum backtest | 1 rolling-origin fold (2+ folds required for a `reliable` result) |
| Network access | None |

### Complete-month rule

The month containing the current time is still open and is **excluded from
training**. If the model is built on 16 November, it trains through October and
targets November. This prevents month-to-date activity from leaking into the
backtest or the forecast. The payload exposes both dates:

- `data_cutoff` — last complete month used for training (`YYYY-MM`)
- `target_month` — month being forecast (`data_cutoff` + 1)

### Timezone handling

`incident_date` is a **naive Philippine wall-clock** value from the form or CSV
“Date Filed”. It is used as-is. `created_at` is stored in **naive UTC**, so only
that fallback is converted to Philippine time. A late-evening incident on the
last day of a month is therefore not pushed into the next month. Blank incident
dates also fall back to Philippine time, not UTC.

### Reporting gaps

A calendar month with **no incident reports at all** is ambiguous: it may mean
true zero incidents or missing reporting. The model does not silently treat such
a month as a zero. It uses only the most recent continuous reporting run, lists
the unobserved months, and reports how many months were excluded. If the most
recent complete month has no reports, the model refuses to forecast rather than
inventing recent activity.

Severity weights match the existing rule-based score:

| Severity | Weight |
|---|---|
| Critical | 4 |
| High | 3 |
| Medium | 2 |
| Low | 1 |

---

## 3. Model and features

Two small candidates are trained on the same feature set:

1. **Ridge Regression** with standardisation (`alpha = 1.0`).
2. **Random Forest Regressor** (250 trees, `max_depth = 2`, `min_samples_leaf = 2`, fixed seed).

A **rolling-origin backtest** trains on earlier months and tests on the next
month. It compares the candidates on a combined error:

```text
combined MAE = MAE(count) + MAE(score) / 4
```

The lower-error model is refitted on all eligible purok-month rows and used for
the forecast.

### Baselines and skill score

The same backtest folds also score four simple, fixed baselines:

- **Last Month** — persistence: copy the previous month's count/score.
- **Rolling 3-Month Mean** — mean of the previous up to three months.
- **Purok Mean** — mean of that purok's training rows.
- **Global Mean** — mean of all training rows.

The best baseline is reported. `skill_score` is:

```text
1 - (model combined MAE / best baseline combined MAE)
```

A positive skill score means the learned model beat the baseline. The model is
marked `reliable` only when it beats the baseline, has **at least two backtest
folds**, and has skill **≥ 0.05**. Otherwise the UI and PDF show an advisory
message and confidence is forced to `LOW`. The forecast is still displayed for
reference, while the rule-based 30-day indicator remains the trusted fallback.

### Features

- Linear month index (trend)
- Previous month's count
- Count two months ago
- Three-month rolling average count
- Sine and cosine of month-of-year, **only when at least 24 complete months**
  of history exist (`seasonality_used` exposes the decision)
- One-hot purok indicators

The model predicts `count` and `score` jointly. Counts are clipped at zero and
rounded to whole incidents. Scores are then made coherent with counts:

- count `0` ⇒ score `0`
- otherwise `count ≤ score ≤ 4 × count`

### Prediction ranges

`count_low`/`count_high` and `score_low`/`score_high` are **empirical 80%
ranges** derived from the selected model's absolute backtest residuals. A
per-purok range is used when that purok has at least two residual observations;
otherwise the pooled range is used (`interval_source` says which). These are
not formal confidence intervals and do not assume a probability distribution.

---

## 4. Outputs

For every purok:

- `predicted_count` — expected incidents in the forecast month
- `predicted_score` — expected severity-weighted score
- `count_low`, `count_high`, `score_low`, `score_high` — empirical 80% range
- `level` — `LOW`, `MODERATE`, `HIGH`, or `CRITICAL`
- `trend` — `up`, `down`, or `flat` versus the latest complete month
- `last_count`, `last_score` — latest complete month
- `confidence`, `data_quality`, `observed_months`, `trailing_zero_months`

Barangay-wide:

- `barangay_level` — **the highest purok level**, not a sum of purok thresholds
- `total_predicted_count` — sum of purok predictions
- `hotspot` — purok with the highest predicted score, then count
- `data_cutoff`, `target_month`, `next_month` (alias for `target_month`)
- `baseline`, `baseline_mae_count`, `baseline_mae_score`, `skill_score`,
  `beat_baseline`, `reliable`, `warning`
- `data_quality` — status, calendar/history/excluded month counts, unobserved
  months, and notes
- `model_version`, `feature_version`, `trained_at`, `trained_rows`,
  `training_months`, `history_months`, `folds`

### Level bands

| Level | Rule |
|---|---|
| `CRITICAL` | score ≥ 12 or count ≥ 5 |
| `HIGH` | score ≥ 7 or count ≥ 3 |
| `MODERATE` | score ≥ 3 or count ≥ 1 |
| `LOW` | otherwise |

These are the same bands used by the rule-based 30-day indicator, so the two
views remain comparable.

### Confidence

| Confidence | Requirement |
|---|---|
| `HIGH` | reliable, ≥ 12 complete months, ≥ 10 reported months, combined MAE ≤ 2.0, count range half-width ≤ 1 |
| `MEDIUM` | reliable, ≥ 6 complete months, combined MAE ≤ 4.0 |
| `LOW` | anything else, including any result that is not `reliable` |

Confidence describes **history length, backtest error, and baseline skill**, not
statistical certainty. With a short barangay history it will usually be `LOW`.

---

## 5. Validation on the live snapshot (2026-11-16)

| Metric | Value |
|---|---|
| Incidents available | 30 |
| Calendar history | June–October 2026 (5 complete months) |
| Open month excluded | November 2026 (1 incident so far) |
| Purok-month training rows | 18 |
| Backtest folds | 1 |
| Selected model | Random Forest |
| MAE, incident count | 0.63 per purok-month |
| MAE, weighted score | 2.08 per purok-month |
| Best baseline | Last Month (0.67 / 2.17) |
| Skill score | 0.048 |
| Reliable? | **No** — one fold and marginal skill; advisory only |
| Confidence | `LOW` |
| Data cutoff | October 2026 |
| Forecast target | November 2026 |
| Prediction range | ±1 incident (pooled 80% backtest range) |
| Total predicted incidents | 11 across all puroks |
| Barangay-wide level | `MODERATE` (highest purok level) |
| Seasonality used | No (fewer than 24 complete months) |

These figures are **small-sample estimates**. One backtest fold is enough to
demonstrate the pipeline, not enough to claim generalisation. The UI therefore
labels this result as advisory and the rule-based indicator remains the trusted
fallback.

---

## 6. Fallback behaviour

`build_forecast()` always returns a render-safe dictionary. It returns
`available: False` with a human-readable `reason` when:

- `numpy` / `scikit-learn` are not installed;
- there are no dated incidents;
- fewer than 3 complete months of history exist;
- the most recent complete month has no incident reports;
- fewer than 8 eligible purok-month rows exist;
- the rolling backtest cannot train a fold;
- any unexpected error occurs.

In every such case the dashboard, analytics page, and PDF keep the existing
rule-based 30-day assessment and show the reason. The application never crashes
because the model is unavailable.

---

## 7. Privacy and security

- **Offline only.** Training and inference run in the same Python process as the
  Flask app. No record is sent to any external service.
- **Data minimisation.** Only purok, severity, and date are read. PII columns are
  never selected by the forecasting path.
- **No persistent model file.** Models are trained in memory. A bounded
  in-process cache stores only aggregate forecast dictionaries (no PII) and is
  keyed by a hash of the complete-month counts/scores and month. It invalidates
  automatically when a complete month's data changes; adding an incident in the
  still-open month does not retrain the model.
- **No new endpoints.** Forecasts are rendered inside already-authenticated
  pages and the PDF report; the model is not exposed as a public API.
- **Read-only.** Forecasting never writes to the database.
- **Test evidence.** `tests/forecasting_test.py` covers the timezone, complete-month,
  baseline, range, gap, coherence, cache, and seasonality rules;
  `tests/security_test.py` asserts the forecasting path references no PII fields and
  that rendering still works when the ML libraries are missing.

---

## 8. Limitations

1. **Very small dataset.** Thirty incidents over five complete months is enough
   for a demonstration, not for reliable inference.
2. **One or two backtest folds.** The live snapshot has one fold, so model
   selection and skill are unstable.
3. **Marginal baseline skill.** The live model beat last-month persistence by a
   small margin (0.048 skill), which is why it is marked advisory.
4. **Monthly aggregation.** Within-month timing and reporting bursts are lost.
5. **No causal structure.** The model learns correlation in past counts; it does
   not know about patrols, fiestas, school calendars, weather, or new residents.
6. **Reporting bias.** A purok with more reporting confidence may look “hotter”
   even if underlying crime is similar.
7. **Seasonality is off by default.** With fewer than 24 complete months, the
   sine/cosine terms cannot be estimated reliably and are not used.
8. **Rounding.** Integer counts hide uncertainty; the 80% range is a better guide
   than the point estimate alone.
9. **Concept drift.** Changes in personnel, boundaries, or recording practice
   invalidate the learned pattern; retraining is required.
10. **Demo/sample records.** New installs may contain seeded sample incidents;
    forecasts on demo data are illustrative only.
11. **Month-to-month target.** The forecast is for the month after the last
    complete month. Run mid-month, that is the current calendar month, not
    necessarily “next month” from the reader's perspective.
12. **Single barangay.** The model is not transferable to another barangay
    without retraining on that barangay's records.

---

## 9. Ethical considerations

- Publish the limitation text wherever the forecast appears; the UI and PDF
  already do this.
- Keep a human decision-maker in the loop for patrol and case actions.
- Do not use the forecast to justify blanket surveillance or to stigmatise a
  purok or its residents.
- Treat a `LOW` forecast as “no signal in sparse data”, not proof of safety.
- Treat an advisory forecast (not `reliable`) as a reference, not an operational
  instruction.
- Review the model after any change in recording practice, purok boundaries, or
  staffing.
- Because the system is offline, no resident data leaves the barangay PC; this
  is a deliberate privacy safeguard, not an implementation shortcut.

---

## 10. Operations

| Task | Action |
|---|---|
| Install dependencies | `pip install -r requirements.txt` (includes `numpy`, `scipy`, `scikit-learn`) |
| Check the model | `python tests/forecasting_test.py` |
| Check full app | `python tests/smoke_test.py` |
| Check security | `python tests/security_test.py` |
| Dependency audit | `python -m pip_audit -r requirements.txt` |
| Retrain | Automatic on page load; cached until a complete month's data changes or the month rolls over |
| Monitor | Watch `skill_score`, `reliable`, the backtest MAE, and confidence in the UI/PDF |
| Retire | Remove the ML dependencies and the module import; the rule-based forecast remains |

### When to distrust the forecast

- `reliable` is false, or confidence stays `LOW` after more than a year of records.
- Backtest MAE is close to or above the average monthly incident count.
- Skill score is near zero or negative versus the best baseline.
- The selected model changes every month.
- `data_quality.status` is not `OK`, or recent months are missing.
- A known event (fiesta, school opening, new subdivision) is absent from the
  features.
- Incident recording practice changed.

In those cases, use the rule-based 30-day indicator and field reports instead.

---

## 11. Reproduction

```bat
cd ThreaSense-Public
python tests/forecasting_test.py --verbose
python tests/smoke_test.py --verbose
python tests/security_test.py --verbose
```

The model can also be inspected directly:

```python
from forecasting import build_forecast
result = build_forecast(records, ZONES, as_of=datetime.now(PH_TZ))
```

`records` is a list of dictionaries with `zone`, `severity`, and `date`.

---

## 12. Version history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-11-15 | Initial offline Ridge/Random-Forest forecaster with rolling-origin backtest, confidence reporting, rule-based fallback, dashboard/analytics/PDF integration, and privacy guardrails |
| 1.1 | 2026-11-16 | Complete-month cutoff and explicit forecast target; PHT/UTC timezone fix; last-month/rolling/purok/global baselines and skill-score gate; empirical 80% prediction ranges; reporting-gap handling; score/count coherence; 24-month seasonality gate; in-process cache and model/feature metadata; advisory downgrade when the baseline win is weak or based on fewer than two folds |
