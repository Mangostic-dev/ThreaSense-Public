"""Offline threat forecasting for ThreaSense.

The model is deliberately small and local. It learns from monthly incident
counts and severity-weighted scores per purok, using lagged counts, a time
trend, and (only when enough history exists) month-of-year seasonality. A
rolling-origin backtest compares a regularized linear model with a shallow
random forest, and also scores simple baselines on exactly the same folds. The
learned model is only treated as trustworthy when it beats those baselines.

No record ever leaves the barangay PC: training happens in-process against the
local SQLite data, and the module falls back to the existing rule-based score
when there is not enough history or scikit-learn is unavailable.

Statistical guardrails in this version:

* Only **complete** calendar months are used for training. The month containing
  ``as_of`` is treated as partial and excluded, so month-to-date activity cannot
  leak into the evaluation or the forecast.
* Backtest results include last-month persistence, a rolling three-month mean,
  a per-purok mean, and a global mean. ``skill_score`` shows whether the learned
  model actually improved on the best baseline.
* Empirical prediction ranges come from backtest residuals.
* Months with no incident reports at all are reported as unobserved and kept
  out of the training rows instead of being silently treated as true zeroes.
* Predicted scores are kept coherent with predicted counts (a count of zero
  implies a score of zero; otherwise ``count <= score <= 4 * count``).
* Sine/cosine seasonality is used only with at least two full years of history.
"""

from __future__ import annotations

import copy
import hashlib
import threading
from calendar import month_name
from datetime import date, datetime, timezone
from math import ceil, cos, pi, sin

try:
    import numpy as np
    from sklearn.ensemble import RandomForestRegressor
    from sklearn.linear_model import Ridge
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    ML_AVAILABLE = True
    ML_IMPORT_ERROR = ""
except Exception as exc:  # pragma: no cover - exercised only without the extra packages
    np = None
    ML_AVAILABLE = False
    ML_IMPORT_ERROR = str(exc)

MODEL_VERSION = '1.1'
FEATURE_VERSION = '2'
SEVERITY_WEIGHTS = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
LEVEL_RANK = {'LOW': 0, 'MODERATE': 1, 'HIGH': 2, 'CRITICAL': 3}
MIN_MONTHS = 3
MIN_TRAIN_ROWS = 8
SEASONALITY_MIN_MONTHS = 24
INTERVAL_LEVEL = 0.8
CACHE_MAX = 8
BASELINES = ('Last Month', 'Rolling 3-Month Mean', 'Purok Mean', 'Global Mean')

_CACHE = {}
_CACHE_LOCK = threading.Lock()


def threat_level(count, score):
    """Map a predicted count/score to the same bands used elsewhere."""
    if score >= 12 or count >= 5:
        return 'CRITICAL'
    if score >= 7 or count >= 3:
        return 'HIGH'
    if score >= 3 or count >= 1:
        return 'MODERATE'
    return 'LOW'


def _highest_level(zones):
    """Barangay posture follows its most exposed purok.

    Summing every purok's predicted count would cross the per-purok thresholds
    and label an ordinary barangay-wide month as CRITICAL, which is misleading.
    The per-purok indicators are designed for one purok at a time, so the
    barangay level is the maximum of those indicators.
    """
    return max((z['level'] for z in zones),
               key=lambda level: LEVEL_RANK.get(level, 0),
               default='LOW')


def _month_key(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        value = value.date()
    if not isinstance(value, date):
        return None
    return (value.year, value.month)


def _month_add(key, delta):
    index = key[0] * 12 + (key[1] - 1) + delta
    return index // 12, index % 12 + 1


def _month_label(key):
    return f"{month_name[key[1]]} {key[0]}"


def _month_key_text(key):
    return f'{key[0]:04d}-{key[1]:02d}'


def _one_hot(zone, zones):
    return [1.0 if zone == z else 0.0 for z in zones]


def _feature_row(zone, zones, trend, month_num, lag1, lag2, roll3,
                 use_seasonality):
    """Feature vector shared by every candidate and by inference."""
    row = [float(trend), float(lag1), float(lag2), float(roll3)]
    if use_seasonality:
        angle = 2.0 * pi * (month_num - 1) / 12.0
        row.extend([sin(angle), cos(angle)])
    return row + _one_hot(zone, zones)


def _build_panel(records, zones, as_of):
    """Return monthly counts/scores per zone over complete months only.

    ``as_of`` is the moment being forecast from. The month containing
    ``as_of`` is incomplete, so the panel stops at the previous month. When
    ``as_of`` is omitted, the latest month present in the records is treated
    as complete (useful for deterministic tests and direct library calls).
    """
    valid = []
    for rec in records:
        key = _month_key(rec.get('date'))
        zone = rec.get('zone')
        if key is None or zone not in zones:
            continue
        valid.append((key, zone, rec.get('severity') or 'Low'))
    if not valid:
        return {'reason': 'No dated incidents are available to train on.'}

    if as_of is not None:
        as_of_key = _month_key(as_of)
        if as_of_key is None:
            return {'reason': 'The as-of date could not be interpreted.'}
        cutoff = _month_add(as_of_key, -1)
    else:
        cutoff = max(k for k, _, _ in valid)

    filtered = [(key, zone, severity) for key, zone, severity in valid
                if key <= cutoff]
    if not filtered:
        return {'reason': 'No complete calendar month of history is available '
                          'yet; the current month is still in progress.'}

    origin = min(k for k, _, _ in filtered)
    months = []
    cursor = origin
    while cursor <= cutoff:
        months.append(cursor)
        cursor = _month_add(cursor, 1)

    counts = {z: [0] * len(months) for z in zones}
    scores = {z: [0] * len(months) for z in zones}
    observed = [False] * len(months)
    index_of = {key: i for i, key in enumerate(months)}
    for key, zone, severity in filtered:
        i = index_of[key]
        counts[zone][i] += 1
        scores[zone][i] += SEVERITY_WEIGHTS.get(severity, 1)
        observed[i] = True

    if not observed or not observed[-1]:
        return {'reason': 'The most recent complete month has no incident '
                          'reports, so recent activity cannot be estimated '
                          'reliably yet.'}

    calendar_months = len(months)
    unobserved_all = [key for key, flag in zip(months, observed) if not flag]

    # Use only the most recent continuous reporting run. Older isolated months
    # separated by a gap cannot supply honest lags, and mixing them with the
    # current run makes the history look longer than it really is.
    last_gap = max((i for i, flag in enumerate(observed) if not flag),
                   default=-1)
    start = last_gap + 1
    if start > 0:
        months = months[start:]
        counts = {z: values[start:] for z, values in counts.items()}
        scores = {z: values[start:] for z, values in scores.items()}
        observed = observed[start:]

    return {
        'months': months,
        'counts': counts,
        'scores': scores,
        'observed': observed,
        'cutoff': cutoff,
        'calendar_months': calendar_months,
        'excluded_months': calendar_months - len(months),
        'unobserved_all': unobserved_all,
        'reason': '',
    }


def _training_rows(zones, months, counts, scores, observed, use_seasonality):
    """Purok-month rows with clean, observed lag values.

    A row is created only when the target month and every month used by its
    lag/rolling features contain at least one report somewhere in the barangay.
    An all-zero month is ambiguous (true zero incidents vs. no reporting), so
    it is not silently used as a training target or a zero lag.
    """
    rows = []
    for zone in zones:
        for i in range(2, len(months)):
            window = list(range(max(0, i - 3), i))
            if not observed[i] or any(not observed[j] for j in window):
                continue
            roll_window = counts[zone][max(0, i - 3):i]
            roll3 = sum(roll_window) / len(roll_window) if roll_window else 0.0
            rows.append({
                'month_idx': i,
                'zone': zone,
                'features': _feature_row(
                    zone, zones, i, months[i][1],
                    counts[zone][i - 1], counts[zone][i - 2], roll3,
                    use_seasonality),
                'count': counts[zone][i],
                'score': scores[zone][i],
            })
    return rows


def _make_candidates():
    return {
        'Ridge Regression': lambda: make_pipeline(
            StandardScaler(), Ridge(alpha=1.0)),
        'Random Forest': lambda: RandomForestRegressor(
            n_estimators=250, max_depth=2, min_samples_leaf=2,
            random_state=42, n_jobs=1),
    }


def _mean(values, default=0.0):
    return sum(values) / len(values) if values else default


def _baseline_value(name, row, counts, scores, train_rows):
    """Predict one test row using a simple, fixed rule."""
    zone = row['zone']
    i = row['month_idx']
    if name == 'Last Month':
        return counts[zone][i - 1], scores[zone][i - 1]
    if name == 'Rolling 3-Month Mean':
        window = counts[zone][max(0, i - 3):i]
        score_window = scores[zone][max(0, i - 3):i]
        return _mean(window), _mean(score_window)
    if name == 'Purok Mean':
        sub = [r for r in train_rows if r['zone'] == zone]
        return _mean([r['count'] for r in sub]), _mean([r['score'] for r in sub])
    # Global Mean
    return (_mean([r['count'] for r in train_rows]),
            _mean([r['score'] for r in train_rows]))


def _summary(values):
    summary = {
        'mae_count': _mean(values['count']),
        'mae_score': _mean(values['score']),
        'folds': values['folds'],
    }
    summary['combined'] = summary['mae_count'] + summary['mae_score'] / 4.0
    return summary


def _quantile(values, q):
    if not values:
        return 0.0
    return float(np.quantile(np.asarray(values, dtype=float), q))


def _backtest(rows, months, counts, scores, n_months):
    """Rolling-origin errors for candidates and simple baselines.

    Baselines are evaluated on exactly the same test rows as the candidates, so
    the eventual ``skill_score`` is an apples-to-apples comparison.
    """
    candidates = _make_candidates()
    errors = {
        name: {'count': [], 'score': [], 'folds': 0, 'zones': {}}
        for name in candidates
    }
    baseline_errors = {
        name: {'count': [], 'score': [], 'folds': 0}
        for name in BASELINES
    }
    folds = 0
    for test_month in range(3, n_months):
        train = [r for r in rows if r['month_idx'] < test_month]
        test = [r for r in rows if r['month_idx'] == test_month]
        if len(train) < MIN_TRAIN_ROWS or not test:
            continue
        folds += 1
        x_train = np.array([r['features'] for r in train], dtype=float)
        y_train = np.array([[r['count'], r['score']] for r in train], dtype=float)
        x_test = np.array([r['features'] for r in test], dtype=float)
        y_test = np.array([[r['count'], r['score']] for r in test], dtype=float)

        for name, factory in candidates.items():
            try:
                model = factory()
                model.fit(x_train, y_train)
                pred = np.asarray(model.predict(x_test), dtype=float).reshape(-1, 2)
            except Exception:
                continue
            errors[name]['folds'] += 1
            for j, row in enumerate(test):
                abs_count = abs(float(pred[j, 0]) - float(y_test[j, 0]))
                abs_score = abs(float(pred[j, 1]) - float(y_test[j, 1]))
                errors[name]['count'].append(abs_count)
                errors[name]['score'].append(abs_score)
                zone_bucket = errors[name]['zones'].setdefault(
                    row['zone'], {'count': [], 'score': []})
                zone_bucket['count'].append(abs_count)
                zone_bucket['score'].append(abs_score)

        for name in BASELINES:
            baseline_errors[name]['folds'] += 1
            for j, row in enumerate(test):
                base_count, base_score = _baseline_value(
                    name, row, counts, scores, train)
                baseline_errors[name]['count'].append(
                    abs(base_count - float(y_test[j, 0])))
                baseline_errors[name]['score'].append(
                    abs(base_score - float(y_test[j, 1])))

    if folds < 1:
        return None

    # A candidate that failed a fold cannot be compared fairly with one that
    # did not, so only fully successful candidates are eligible.
    model_summary = {}
    zone_summary = {}
    for name, values in errors.items():
        if values['folds'] != folds or not values['count']:
            continue
        model_summary[name] = _summary(values)
        zone_summary[name] = {
            zone: {
                'mae_count': _mean(bucket['count']),
                'mae_score': _mean(bucket['score']),
                'count_errors': list(bucket['count']),
                'score_errors': list(bucket['score']),
            }
            for zone, bucket in values['zones'].items()
        }
    baseline_summary = {}
    for name, values in baseline_errors.items():
        if values['folds'] == folds and values['count']:
            baseline_summary[name] = _summary(values)
    if not model_summary:
        return None

    best = min(model_summary, key=lambda name: model_summary[name]['combined'])
    best_baseline = None
    if baseline_summary:
        best_baseline = min(
            baseline_summary,
            key=lambda name: baseline_summary[name]['combined'])

    chosen_count_errors = errors[best]['count']
    chosen_score_errors = errors[best]['score']
    return {
        'model_name': best,
        'metrics': model_summary[best],
        'models': model_summary,
        'zone_metrics': zone_summary.get(best, {}),
        'baseline_name': best_baseline,
        'baseline_metrics': baseline_summary.get(best_baseline, {}),
        'baselines': baseline_summary,
        'interval_count': ceil(_quantile(chosen_count_errors, INTERVAL_LEVEL)),
        'interval_score': round(_quantile(chosen_score_errors, INTERVAL_LEVEL), 1),
        'folds': folds,
    }


def _coherent_prediction(count, score):
    """Keep predicted score physically consistent with predicted count.

    Every incident contributes at least one weight point and at most four, so a
    nonzero count must have a score in ``[count, 4 * count]``. A zero count
    implies a zero score.
    """
    count = max(0, int(round(float(count))))
    if count == 0:
        return 0, 0.0
    score = max(0.0, float(score))
    score = min(max(score, float(count)), 4.0 * count)
    return count, round(score, 1)


def _confidence(months, combined, reported_months, reliable,
                interval_count):
    if not reliable:
        return 'LOW'
    if (months >= 12 and reported_months >= 10 and combined <= 2.0
            and interval_count <= 1):
        return 'HIGH'
    if months >= 6 and combined <= 4.0:
        return 'MEDIUM'
    return 'LOW'


def _zone_quality(counts, months):
    observed_months = sum(1 for value in counts if value > 0)
    trailing_zero = 0
    for value in reversed(counts):
        if value == 0:
            trailing_zero += 1
        else:
            break
    if observed_months == 0:
        quality = 'NO_HISTORY'
    elif trailing_zero >= 3:
        quality = 'NO_RECENT_DATA'
    elif observed_months < max(3, len(months) // 2):
        quality = 'SPARSE'
    else:
        quality = 'OK'
    return {
        'observed_months': observed_months,
        'trailing_zero_months': trailing_zero,
        'quality': quality,
    }


def _zone_confidence(quality, observed_months, reliable, halfwidth_count):
    if not reliable or quality in ('NO_HISTORY', 'NO_RECENT_DATA'):
        return 'LOW'
    if observed_months >= 10 and halfwidth_count <= 1:
        return 'HIGH'
    if observed_months >= 5 and halfwidth_count <= 2:
        return 'MEDIUM'
    return 'LOW'


def _panel_fingerprint(zones, panel):
    """Stable cache key over exactly the data that can change a forecast.

    Incident dates inside the partial month are intentionally outside the
    fingerprint, because they do not enter training until the month closes.
    """
    digest = hashlib.sha256()
    digest.update(MODEL_VERSION.encode('ascii'))
    digest.update(FEATURE_VERSION.encode('ascii'))
    digest.update(str((SEASONALITY_MIN_MONTHS, INTERVAL_LEVEL)).encode('ascii'))
    digest.update(repr(tuple(zones)).encode('utf-8'))
    digest.update(repr(panel['cutoff']).encode('ascii'))
    for zone in zones:
        digest.update(repr(tuple(panel['counts'][zone])).encode('ascii'))
        digest.update(repr(tuple(panel['scores'][zone])).encode('ascii'))
    digest.update(repr(tuple(panel['observed'])).encode('ascii'))
    digest.update(repr(tuple(panel['unobserved_all'])).encode('ascii'))
    digest.update(repr((panel['calendar_months'],
                        panel['excluded_months'])).encode('ascii'))
    return digest.hexdigest()


def _cache_get(key):
    with _CACHE_LOCK:
        value = _CACHE.get(key)
    if value is None:
        return None
    result = copy.deepcopy(value)
    result['cache_hit'] = True
    return result


def _cache_put(key, value):
    with _CACHE_LOCK:
        if len(_CACHE) >= CACHE_MAX:
            _CACHE.pop(next(iter(_CACHE)), None)
        _CACHE[key] = copy.deepcopy(value)


def clear_cache():
    """Drop all in-process forecasts (used by tests and after bulk changes)."""
    with _CACHE_LOCK:
        _CACHE.clear()


def build_forecast(records, zones, as_of=None):
    """Build a forecast for the month after the last complete month.

    ``records`` is an iterable of dicts with ``zone``, ``severity`` and
    ``date``. ``zones`` is the ordered purok list. Returns a dict that is
    always safe to render; ``available`` is False when the model cannot run.

    The target is deliberately the month after the data cutoff, not the
    calendar month containing ``as_of``. This prevents partial-month leakage
    and keeps the same rolling-origin logic used by the backtest.
    """
    if not ML_AVAILABLE:
        return {'available': False,
                'reason': 'Machine-learning libraries are not installed.'}
    try:
        records = list(records)
        zones = list(zones)
        panel = _build_panel(records, zones, as_of)
        if panel.get('reason'):
            return {'available': False, 'reason': panel['reason']}

        months = panel['months']
        counts = panel['counts']
        scores = panel['scores']
        observed = panel['observed']
        history_months = len(months)
        reported_months = sum(1 for flag in observed if flag)
        unobserved = panel['unobserved_all']
        calendar_months = panel['calendar_months']
        excluded_months = panel['excluded_months']
        if history_months < MIN_MONTHS:
            return {'available': False,
                    'reason': f'Only {history_months} complete month(s) of '
                              f'history; {MIN_MONTHS} are needed.'}

        # Prediction needs two clean lags and a clean rolling window. If the
        # most recent complete month (or its neighbours) had no reports at all,
        # a forecast would be fabricated from ambiguous zeros.
        recent_window = list(range(max(0, history_months - 3), history_months))
        if any(not observed[i] for i in recent_window):
            return {'available': False,
                    'reason': 'The most recent complete month(s) contain no '
                              'incident reports, so recent activity cannot be '
                              'estimated reliably yet.'}

        use_seasonality = history_months >= SEASONALITY_MIN_MONTHS
        rows = _training_rows(zones, months, counts, scores, observed,
                              use_seasonality)
        if len(rows) < MIN_TRAIN_ROWS:
            return {'available': False,
                    'reason': 'Too few complete purok-month records to train '
                              'a model.'}

        cache_key = _panel_fingerprint(zones, panel)
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached

        backtest = _backtest(rows, months, counts, scores, history_months)
        if backtest is None:
            return {'available': False,
                    'reason': 'The rolling backtest did not produce enough '
                              'folds.'}

        model_name = backtest['model_name']
        metrics = backtest['metrics']
        baseline_name = backtest['baseline_name']
        baseline_metrics = backtest['baseline_metrics']
        baseline_combined = baseline_metrics.get('combined', 0.0)
        if baseline_combined > 1e-9:
            skill_score = 1.0 - (metrics['combined'] / baseline_combined)
        else:
            skill_score = 0.0
        beat_baseline = bool(
            baseline_metrics and metrics['combined'] < baseline_combined)
        # Beating a baseline on a single fold, or by a negligible margin, is
        # not enough evidence to call the learned model reliable.
        reliable = bool(beat_baseline and metrics['folds'] >= 2
                        and skill_score >= 0.05)

        x_all = np.array([r['features'] for r in rows], dtype=float)
        y_all = np.array([[r['count'], r['score']] for r in rows], dtype=float)
        model = _make_candidates()[model_name]()
        model.fit(x_all, y_all)

        next_idx = history_months
        target_key = _month_add(months[-1], 1)
        predicted = []
        for zone in zones:
            roll_values = counts[zone][max(0, next_idx - 3):next_idx]
            roll3 = (sum(roll_values) / len(roll_values)
                     if roll_values else 0.0)
            features = _feature_row(
                zone, zones, next_idx, target_key[1],
                counts[zone][next_idx - 1], counts[zone][next_idx - 2],
                roll3, use_seasonality)
            raw = np.asarray(model.predict(np.array([features], dtype=float)),
                             dtype=float).reshape(-1, 2)[0]
            pred_count, pred_score = _coherent_prediction(raw[0], raw[1])
            last_count = counts[zone][next_idx - 1]
            last_score = scores[zone][next_idx - 1]
            if pred_count > last_count + 0.5:
                trend = 'up'
            elif pred_count < last_count - 0.5:
                trend = 'down'
            else:
                trend = 'flat'

            zone_stats = backtest['zone_metrics'].get(zone, {})
            if len(zone_stats.get('count_errors', [])) >= 2:
                halfwidth_count = ceil(_quantile(
                    zone_stats['count_errors'], INTERVAL_LEVEL))
                halfwidth_score = round(_quantile(
                    zone_stats['score_errors'], INTERVAL_LEVEL), 1)
                interval_source = 'purok'
            else:
                halfwidth_count = backtest['interval_count']
                halfwidth_score = backtest['interval_score']
                interval_source = 'pooled'
            quality = _zone_quality(counts[zone], months)
            zone_confidence = _zone_confidence(
                quality['quality'], quality['observed_months'],
                reliable, halfwidth_count)
            predicted.append({
                'zone': zone,
                'predicted_count': pred_count,
                'predicted_score': pred_score,
                'level': threat_level(pred_count, pred_score),
                'last_count': last_count,
                'last_score': last_score,
                'trend': trend,
                'count_low': max(0, pred_count - halfwidth_count),
                'count_high': pred_count + halfwidth_count,
                'score_low': round(max(0.0, pred_score - halfwidth_score), 1),
                'score_high': round(pred_score + halfwidth_score, 1),
                'interval_source': interval_source,
                'data_quality': quality['quality'],
                'observed_months': quality['observed_months'],
                'trailing_zero_months': quality['trailing_zero_months'],
                'confidence': zone_confidence,
            })

        total_count = sum(p['predicted_count'] for p in predicted)
        total_score = round(sum(p['predicted_score'] for p in predicted), 1)
        hotspot = max(predicted,
                      key=lambda p: (p['predicted_score'], p['predicted_count']))
        confidence = _confidence(
            history_months, metrics['combined'], reported_months,
            reliable, backtest['interval_count'])
        target_text = _month_key_text(target_key)
        cutoff_text = _month_key_text(panel['cutoff'])

        notes = []
        if unobserved:
            notes.append(
                f'{len(unobserved)} calendar month(s) had no incident reports. '
                f'Only the most recent continuous run ({history_months} '
                f'month(s)) was used for training.')
        reliability_warning = ''
        if not beat_baseline:
            reliability_warning = (
                'The learned model did not beat the best simple baseline on '
                'the rolling backtest; this outlook is advisory only.')
            notes.append(reliability_warning)
        elif not reliable:
            reliability_warning = (
                'The learned model beat the best baseline only marginally or '
                'on too few backtest folds; this outlook is advisory only.')
            notes.append(reliability_warning)
        if not use_seasonality:
            notes.append(
                f'Seasonality is disabled until at least '
                f'{SEASONALITY_MIN_MONTHS} complete months exist.')

        result = {
            'available': True,
            'reason': '',
            'model_name': model_name,
            'model_version': MODEL_VERSION,
            'feature_version': FEATURE_VERSION,
            'trained_at': datetime.now(timezone.utc).isoformat(
                timespec='seconds'),
            'trained_rows': len(rows),
            'training_months': len({row['month_idx'] for row in rows}),
            'history_months': history_months,
            'calendar_months': calendar_months,
            'excluded_months': excluded_months,
            'reported_months': reported_months,
            'data_cutoff': cutoff_text,
            'data_cutoff_label': _month_label(panel['cutoff']),
            'target_month': target_text,
            'target_month_label': _month_label(target_key),
            # Backwards-compatible aliases: the target is the month after the
            # last complete month, which is the model's next month.
            'next_month': target_text,
            'next_month_label': _month_label(target_key),
            'seasonality_used': use_seasonality,
            'mae_count': round(metrics['mae_count'], 2),
            'mae_score': round(metrics['mae_score'], 2),
            'baseline': baseline_name,
            'baseline_mae_count': round(
                baseline_metrics.get('mae_count', 0.0), 2),
            'baseline_mae_score': round(
                baseline_metrics.get('mae_score', 0.0), 2),
            'skill_score': round(skill_score, 4),
            'beat_baseline': beat_baseline,
            'reliable': reliable,
            'folds': metrics['folds'],
            'confidence': confidence,
            'interval_level': INTERVAL_LEVEL,
            'interval_halfwidth_count': backtest['interval_count'],
            'interval_halfwidth_score': backtest['interval_score'],
            'data_quality': {
                'status': ('OK' if not unobserved else 'GAPS'),
                'history_months': history_months,
                'calendar_months': calendar_months,
                'excluded_months': excluded_months,
                'reported_months': reported_months,
                'unobserved_months': [_month_key_text(key)
                                      for key in unobserved],
                'unobserved_count': len(unobserved),
                'notes': notes,
            },
            'warning': reliability_warning,
            'zones': predicted,
            'total_predicted_count': total_count,
            'total_predicted_score': total_score,
            'barangay_level': _highest_level(predicted),
            'hotspot': hotspot,
            'cache_hit': False,
        }
        _cache_put(cache_key, result)
        return result
    except Exception as exc:
        return {'available': False,
                'reason': f'Forecast unavailable: {exc}'}
