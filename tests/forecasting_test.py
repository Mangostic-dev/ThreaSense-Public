"""Focused tests for the offline forecasting module.

Runs without a database or Flask app: it feeds synthetic incident summaries to
``forecasting.build_forecast`` and verifies the model's contract, the fallback
paths, the complete-month cutoff, baseline comparison, prediction ranges,
data-quality flags, score/count coherence, caching, and privacy guardrails.

Usage:
    python forecasting_test.py            # compact PASS/FAIL report
    python forecasting_test.py --verbose  # print every passing check

Exit code: 0 if no failures, 1 otherwise.
"""

from __future__ import annotations

import sys
from datetime import date, datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import forecasting

VERBOSE = "--verbose" in sys.argv
ZONES = ['Purok 1', 'Purok 2', 'Purok 3', 'Purok 4', 'Purok 5', 'Purok 6']
SEVERITIES = ['Low', 'Medium', 'High', 'Critical']
LEVEL_RANK = {'LOW': 0, 'MODERATE': 1, 'HIGH': 2, 'CRITICAL': 3}

RESULTS: list[tuple[str, str, str]] = []


def check(name: str, condition: bool, detail: str = "") -> bool:
    status = "PASS" if condition else "FAIL"
    RESULTS.append((status, name, detail))
    if VERBOSE or not condition:
        print(f"  [{status}] {name}" + (f"  - {detail}" if detail else ""))
    return bool(condition)


def warn(name: str, detail: str = "") -> None:
    RESULTS.append(("WARN", name, detail))
    print(f"  [WARN] {name}" + (f"  - {detail}" if detail else ""))


def month_start(year: int, month: int) -> date:
    return date(year, month, 1)


def add_months(value: date, delta: int) -> date:
    index = value.year * 12 + (value.month - 1) + delta
    return date(index // 12, index % 12 + 1, 1)


def synthetic_records(months: int = 14) -> list[dict]:
    """A deterministic, gently rising six-purok history."""
    start = date(2025, 1, 1)
    records = []
    for offset in range(months):
        when = add_months(start, offset)
        for zi, zone in enumerate(ZONES):
            volume = (zi % 3) + 1 + offset // 5
            if zi == 5 and offset % 4 == 0:
                volume = 0
            for n in range(volume):
                records.append({
                    'zone': zone,
                    'severity': SEVERITIES[(offset + zi + n) % len(SEVERITIES)],
                    'date': datetime(when.year, when.month, min(1 + n, 27), 10, 0),
                })
    return records


print("=" * 68)
print(" ThreaSense forecasting test")
print(f" python: {sys.version.split()[0]}")
print("=" * 68)

# ── Availability ────────────────────────────────────────────────────────────
print("\n--- availability " + "-" * 52)
if forecasting.ML_AVAILABLE:
    check("scikit-learn and numpy import", True, "in-process, no network")
else:
    warn("scikit-learn unavailable in this environment", forecasting.ML_IMPORT_ERROR)

# ── Threat levels share the app's bands ─────────────────────────────────────
print("\n--- threat levels " + "-" * 51)
for count, score, expected in [
    (0, 0, 'LOW'),
    (1, 1, 'MODERATE'),
    (3, 3, 'HIGH'),
    (5, 12, 'CRITICAL'),
    (2, 7, 'HIGH'),
    (4, 12, 'CRITICAL'),
]:
    check(f"count={count} score={score} -> {expected}",
          forecasting.threat_level(count, score) == expected,
          forecasting.threat_level(count, score))

# ── Score/count coherence helper ────────────────────────────────────────────
print("\n--- predicted score coherence " + "-" * 41)
for raw_count, raw_score, want_count, want_score in [
    (0, 0.5, 0, 0.0),
    (1.4, 2.5, 1, 2.5),
    (2, 0.2, 2, 2.0),
    (2, 20.0, 2, 8.0),
    (-1, 3.0, 0, 0.0),
]:
    got_count, got_score = forecasting._coherent_prediction(raw_count, raw_score)
    check(f"raw ({raw_count}, {raw_score}) -> ({want_count}, {want_score})",
          got_count == want_count and got_score == want_score,
          f"got ({got_count}, {got_score})")

# ── Fallback paths ──────────────────────────────────────────────────────────
print("\n--- graceful fallback " + "-" * 48)
empty = forecasting.build_forecast([], ZONES)
check("empty history returns unavailable",
      empty.get('available') is False and bool(empty.get('reason')), str(empty)[:120])

one_month = [{'zone': 'Purok 1', 'severity': 'Low', 'date': date(2026, 1, 5)}]
short = forecasting.build_forecast(one_month, ZONES)
check("one month of history returns unavailable",
      short.get('available') is False and 'month' in short.get('reason', '').lower(),
      str(short)[:140])

original_ml = forecasting.ML_AVAILABLE
try:
    forecasting.ML_AVAILABLE = False
    missing = forecasting.build_forecast(synthetic_records(), ZONES)
    check("missing ML libraries return unavailable",
          missing.get('available') is False and bool(missing.get('reason')),
          str(missing)[:140])
finally:
    forecasting.ML_AVAILABLE = original_ml

# ── Model contract on synthetic history ─────────────────────────────────────
print("\n--- model contract " + "-" * 50)
if not forecasting.ML_AVAILABLE:
    warn("synthetic model checks skipped", "install numpy/scipy/scikit-learn")
else:
    forecasting.clear_cache()
    records = synthetic_records()
    as_of = date(2025, 12, 15)
    result = forecasting.build_forecast(records, ZONES, as_of=as_of)
    check("synthetic history produces a forecast", result.get('available') is True,
          result.get('reason', ''))
    if result.get('available'):
        check("model is chosen from the backtest",
              result['model_name'] in ('Ridge Regression', 'Random Forest'),
              result['model_name'])
        check("open month is excluded from training",
              result['data_cutoff'] == '2025-11'
              and result['target_month'] == '2025-12',
              f"cutoff {result['data_cutoff']} -> target {result['target_month']}")
        check("forecast target is exposed with a readable label",
              result['target_month_label'] == 'December 2025',
              result['target_month_label'])
        check("forecast covers every purok",
              [z['zone'] for z in result['zones']] == ZONES,
              str([z['zone'] for z in result['zones']]))
        check("predicted counts are non-negative",
              all(z['predicted_count'] >= 0 for z in result['zones']))
        check("predicted scores are non-negative",
              all(z['predicted_score'] >= 0 for z in result['zones']))
        check("predicted scores stay coherent with counts",
              all((z['predicted_score'] == 0 if z['predicted_count'] == 0
                   else z['predicted_count'] <= z['predicted_score']
                   <= 4 * z['predicted_count'])
                  for z in result['zones']),
              str([(z['predicted_count'], z['predicted_score'])
                   for z in result['zones']]))
        check("total count equals the sum of purok predictions",
              result['total_predicted_count'] == sum(z['predicted_count'] for z in result['zones']),
              f"{result['total_predicted_count']}")
        check("barangay level is the highest purok level",
              LEVEL_RANK[result['barangay_level']]
              == max(LEVEL_RANK[z['level']] for z in result['zones']),
              f"{result['barangay_level']} vs {[z['level'] for z in result['zones']]}")
        check("hotspot is one of the puroks",
              result['hotspot']['zone'] in ZONES, result['hotspot']['zone'])
        check("confidence is a known band",
              result['confidence'] in ('LOW', 'MEDIUM', 'HIGH'), result['confidence'])
        check("backtest reports at least one fold", result['folds'] >= 1,
              f"{result['folds']} fold(s)")
        check("backtest error is finite and positive",
              result['mae_count'] >= 0 and result['mae_score'] >= 0,
              f"MAE {result['mae_count']} / {result['mae_score']}")
        check("training rows are reported", result['trained_rows'] > 0,
              f"{result['trained_rows']} rows")
        check("training month count is reported",
              result['training_months'] > 0,
              f"{result['training_months']} target month(s)")

        # Baseline trust gate.
        check("backtest reports the best simple baseline",
              result['baseline'] in forecasting.BASELINES, str(result['baseline']))
        check("baseline errors are finite",
              result['baseline_mae_count'] >= 0 and result['baseline_mae_score'] >= 0,
              f"{result['baseline_mae_count']} / {result['baseline_mae_score']}")
        check("skill score is finite",
              isinstance(result['skill_score'], float),
              str(result['skill_score']))
        check("skill score agrees with the baseline comparison",
              (result['skill_score'] > 0) == result['beat_baseline'],
              f"skill {result['skill_score']} / beat {result['beat_baseline']}")
        if not result['beat_baseline']:
            check("non-beating model is downgraded to LOW confidence",
                  result['confidence'] == 'LOW', result['confidence'])
            check("non-beating model carries an advisory warning",
                  bool(result['warning']), result['warning'])
        check("reliability flag matches the baseline gate",
              (not result['reliable'])
              or (result['beat_baseline'] and result['folds'] >= 2),
              f"reliable {result['reliable']} / beat {result['beat_baseline']} "
              f"/ folds {result['folds']}")
        check("a non-beating model is never marked reliable",
              result['beat_baseline'] or not result['reliable'])

        # Empirical prediction ranges.
        for z in result['zones']:
            if not (z['count_low'] >= 0
                    and z['count_low'] <= z['predicted_count'] <= z['count_high']
                    and z['score_low'] >= 0
                    and z['score_low'] <= z['predicted_score'] <= z['score_high']):
                check(f"prediction range contains the point forecast for {z['zone']}",
                      False, str(z))
                break
        else:
            check("prediction ranges contain every point forecast", True,
                  f"±{result['interval_halfwidth_count']} incidents at "
                  f"{result['interval_level']:.0%}")
        check("per-purok confidence is a known band",
              all(z['confidence'] in ('LOW', 'MEDIUM', 'HIGH')
                  for z in result['zones']),
              str([z['confidence'] for z in result['zones']]))
        check("per-purok data quality is reported",
              all(z['data_quality'] in
                  ('OK', 'SPARSE', 'NO_HISTORY', 'NO_RECENT_DATA')
                  for z in result['zones']),
              str([(z['zone'], z['data_quality']) for z in result['zones']]))

        # Metadata for auditing and cache invalidation.
        check("model metadata is exposed",
              result['model_version'] == forecasting.MODEL_VERSION
              and result['feature_version'] == forecasting.FEATURE_VERSION
              and bool(result['trained_at']),
              f"v{result['model_version']} / f{result['feature_version']}")
        check("seasonality is gated to long histories",
              result['seasonality_used'] is False,
              f"{result['history_months']} months")

        # The partial month must not change the model at all.
        dec_spike = records + [
            {'zone': zone, 'severity': 'Critical',
             'date': datetime(2025, 12, 10 + offset, 10, 0)}
            for offset, zone in enumerate(ZONES)
        ]
        forecasting.clear_cache()
        baseline_call = forecasting.build_forecast(records, ZONES, as_of=as_of)
        with_spike = forecasting.build_forecast(dec_spike, ZONES, as_of=as_of)
        check("partial-month incidents do not leak into training",
              with_spike.get('available')
              and with_spike['trained_rows'] == baseline_call['trained_rows']
              and with_spike['zones'] == baseline_call['zones'],
              f"{with_spike.get('trained_rows')} rows")
        check("partial-month incidents do not invalidate the cache",
              with_spike.get('cache_hit') is True,
              str(with_spike.get('cache_hit')))

        again = forecasting.build_forecast(records, ZONES, as_of=as_of)
        check("forecast is deterministic for the same input",
              again.get('zones') == result.get('zones'))
        check("repeat call is served from the in-process cache",
              again.get('cache_hit') is True, str(again.get('cache_hit')))

        # A change inside a complete month must invalidate the cache.
        changed = records + [{'zone': 'Purok 1', 'severity': 'Critical',
                              'date': datetime(2025, 10, 20, 10, 0)}]
        after_change = forecasting.build_forecast(changed, ZONES, as_of=as_of)
        check("complete-month changes invalidate the cache",
              after_change.get('available') and after_change.get('cache_hit') is False,
              str(after_change.get('cache_hit')))

        # All-zero (unobserved) months are reported, not silently treated as zero.
        gap_records = [r for r in records
                       if not (r['date'].year == 2025 and r['date'].month == 7)]
        forecasting.clear_cache()
        gap = forecasting.build_forecast(
            gap_records, ZONES, as_of=date(2026, 2, 15))
        check("a month with no reports is still forecastable",
              gap.get('available') is True, gap.get('reason', ''))
        if gap.get('available'):
            check("unobserved months are listed explicitly",
                  gap['data_quality']['unobserved_months'] == ['2025-07']
                  and gap['data_quality']['unobserved_count'] == 1,
                  str(gap['data_quality']['unobserved_months']))
            check("data-quality status flags the gap",
                  gap['data_quality']['status'] == 'GAPS',
                  gap['data_quality']['status'])
            check("only the continuous reporting run is trained on",
                  gap['calendar_months']
                  == gap['history_months'] + gap['excluded_months'],
                  f"{gap['history_months']} used + "
                  f"{gap['excluded_months']} excluded = "
                  f"{gap['calendar_months']}")

        # If the most recent complete month has no reports, refuse to invent one.
        no_recent = forecasting.build_forecast(
            [r for r in records if r['date'] < datetime(2025, 12, 1)],
            ZONES, as_of=date(2026, 1, 15))
        check("an unreported latest month is refused, not guessed",
              no_recent.get('available') is False
              and 'report' in no_recent.get('reason', '').lower(),
              str(no_recent)[:160])

        # Seasonality only switches on with two years of complete history.
        forecasting.clear_cache()
        long_records = synthetic_records(25)
        long_result = forecasting.build_forecast(
            long_records, ZONES, as_of=date(2027, 2, 15))
        check("seasonality is used with 24+ complete months",
              long_result.get('available') is True
              and long_result['seasonality_used'] is True,
              f"available={long_result.get('available')}, "
              f"months={long_result.get('history_months')}")

    unknown = records + [{'zone': 'Purok 99', 'severity': 'Critical',
                          'date': datetime(2025, 12, 1)}]
    filtered = forecasting.build_forecast(unknown, ZONES, as_of=as_of)
    check("unknown puroks are ignored",
          filtered.get('available') and
          [z['zone'] for z in filtered['zones']] == ZONES)

# ── Privacy guardrail ───────────────────────────────────────────────────────
print("\n--- privacy guardrail " + "-" * 49)
source = (BASE_DIR / "forecasting.py").read_text(
    encoding="utf-8", errors="ignore").lower()
pii = ("complainant", "respondent", "description", "contact", "address", "full_name")
check("module references no personal-data fields",
      not any(term in source for term in pii),
      ", ".join(term for term in pii if term in source) or "zone/severity/date only")

# ── Summary ─────────────────────────────────────────────────────────────────
counts = {}
for status, _name, _detail in RESULTS:
    counts[status] = counts.get(status, 0) + 1

print("\n" + "=" * 68)
print(" FORECASTING TEST SUMMARY")
print("=" * 68)
for key in ("PASS", "WARN", "FAIL"):
    print(f"  {key:<4}: {counts.get(key, 0)}")
print(f"  total: {len(RESULTS)}")

failures = [item for item in RESULTS if item[0] == "FAIL"]
if failures:
    print("\n  FAILURES")
    for _status, name, detail in failures:
        print(f"   - {name}" + (f"  ({detail})" if detail else ""))
    raise SystemExit(1)

print("\nAll forecasting checks passed.")
raise SystemExit(0)
