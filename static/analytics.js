(function () {
  'use strict';

  const dataEl = document.getElementById('analytics-data');
  if (!dataEl || typeof Chart === 'undefined') return;

  const readJSON = (name, fallback) => {
    try { return JSON.parse(dataEl.getAttribute(name) || ''); }
    catch (e) { return fallback; }
  };

  const data = {
    zones: readJSON('data-zones', []),
    zoneData: readJSON('data-zone-data', []),
    types: readJSON('data-types', []),
    typeData: readJSON('data-type-data', []),
    severity: readJSON('data-severity', {}),
    monthly: readJSON('data-monthly', new Array(12).fill(0)),
    status: readJSON('data-status', {}),
    total: Number(dataEl.getAttribute('data-total') || 0)
  };

  const rootEl = document.documentElement;
  const css = getComputedStyle(rootEl);
  const token = (name, fallback) => (css.getPropertyValue(name) || '').trim() || fallback;
  // Mutable palette: re-read on every theme change so labels/point borders
  // never stay stuck on the previous theme's colours (which made the charts
  // look blank in dark mode).
  const C = {};
  const refreshPalette = () => {
    C.text = token('--ts-text', '#141814');
    C.muted = token('--ts-muted', '#5b6259');
    C.border = token('--ts-border', '#e5e1d7');
    C.card = token('--ts-card', '#fffefb');
    C.primary = token('--ts-primary', '#0e6b5b');
    C.primary2 = token('--ts-primary-2', '#148a75');
    C.warn = token('--ts-warn', '#d97706');
    C.danger = token('--ts-danger', '#dc2626');
    C.ok = token('--ts-ok', '#15803d');
  };
  refreshPalette();

  Chart.defaults.font.family = '"Instrument Sans", "Segoe UI", system-ui, sans-serif';
  Chart.defaults.font.size = 11;
  Chart.defaults.color = C.muted;
  Chart.defaults.borderColor = C.border;

  const tooltip = {
    backgroundColor: 'rgba(8,17,14,.94)',
    titleColor: '#f8fafc',
    bodyColor: '#dbe4df',
    footerColor: '#a7b7ae',
    borderColor: 'rgba(255,255,255,.08)',
    borderWidth: 1,
    padding: 12,
    cornerRadius: 10,
    boxPadding: 5,
    usePointStyle: true,
    titleFont: { weight: '600', size: 12 },
    bodyFont: { size: 11.5 }
  };

  const axis = {
    grid: { color: C.border, drawTicks: false },
    border: { display: false },
    ticks: { color: C.muted, padding: 8, maxRotation: 0, autoSkipPadding: 12 }
  };

  const barValueLabels = {
    id: 'barValueLabels',
    afterDatasetsDraw(chart, _args, opts) {
      if (!opts || opts.display === false) return;
      if (!['bar', 'line'].includes(chart.config.type)) return;
      const { ctx } = chart;
      ctx.save();
      ctx.font = '600 11px "Instrument Sans", "Segoe UI", system-ui, sans-serif';
      ctx.fillStyle = opts.color || C.text;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'bottom';
      chart.data.datasets.forEach((ds, di) => {
        chart.getDatasetMeta(di).data.forEach((el, i) => {
          const value = Number(ds.data[i]) || 0;
          if (!value) return;
          const above = chart.config.type === 'bar' && chart.options.indexAxis === 'y'
            ? { x: el.x + 10, y: el.y + 3, align: 'left' }
            : { x: el.x, y: el.y - 7, align: 'center' };
          ctx.textAlign = above.align;
          ctx.fillText(String(value), above.x, above.y);
        });
      });
      ctx.restore();
    }
  };

  const centerText = {
    id: 'centerText',
    afterDraw(chart, _args, opts) {
      if (!opts || !opts.text) return;
      const area = chart.chartArea;
      if (!area) return;
      const { ctx } = chart;
      const x = (area.left + area.right) / 2;
      const y = (area.top + area.bottom) / 2;
      ctx.save();
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = opts.color || C.text;
      ctx.font = '700 24px "Instrument Sans", "Segoe UI", system-ui, sans-serif';
      ctx.fillText(String(opts.text), x, y - 5);
      if (opts.sub) {
        ctx.fillStyle = opts.subColor || C.muted;
        ctx.font = '500 10px "Instrument Sans", "Segoe UI", system-ui, sans-serif';
        ctx.fillText(String(opts.sub), x, y + 14);
      }
      ctx.restore();
    }
  };

  const chartOf = (id) => document.getElementById(id);

  // ── Incidents by purok ────────────────────────────────────────────────
  const zoneCanvas = chartOf('zoneChart');
  if (zoneCanvas) {
    const values = data.zoneData.map(Number);
    const peak = Math.max.apply(null, values.concat([0]));
    new Chart(zoneCanvas, {
      type: 'bar',
      plugins: [barValueLabels],
      data: {
        labels: data.zones,
        datasets: [{
          label: 'Incidents',
          data: values,
          backgroundColor: values.map((v) => v === peak && peak > 0 ? C.warn : C.primary),
          hoverBackgroundColor: values.map((v) => v === peak && peak > 0 ? '#b45309' : C.primary2),
          borderRadius: 9,
          borderSkipped: false,
          maxBarThickness: 46
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 650, easing: 'easeOutQuart' },
        layout: { padding: { top: 18 } },
        plugins: {
          legend: { display: false },
          tooltip: Object.assign({}, tooltip, {
            callbacks: {
              label: (ctx) => ` ${ctx.parsed.y} incident(s)`
            }
          }),
          barValueLabels: { color: C.text }
        },
        scales: {
          x: Object.assign({}, axis, { grid: { display: false } }),
          y: Object.assign({}, axis, {
            beginAtZero: true,
            ticks: Object.assign({}, axis.ticks, { precision: 0, stepSize: 1 })
          })
        }
      }
    });
  }

  // ── Case mix ──────────────────────────────────────────────────────────
  const typeCanvas = chartOf('typePie');
  if (typeCanvas) {
    const palette = ['#0e6b5b', '#d97706', '#be123c', '#0e7490', '#7c3aed',
                     '#4d7c0f', '#c2410c', '#64748b'];
    new Chart(typeCanvas, {
      type: 'doughnut',
      plugins: [centerText],
      data: {
        labels: data.types,
        datasets: [{
          data: data.typeData,
          backgroundColor: palette,
          borderColor: C.card,
          borderWidth: 3,
          hoverOffset: 8
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        animation: { duration: 700, easing: 'easeOutQuart' },
        plugins: {
          centerText: { text: data.total, sub: 'incidents', color: C.text, subColor: C.muted },
          legend: {
            position: 'bottom',
            labels: { usePointStyle: true, pointStyle: 'circle', boxWidth: 8,
                      boxHeight: 8, padding: 13, color: C.muted, font: { size: 10.5 } }
          },
          tooltip: Object.assign({}, tooltip, {
            callbacks: {
              label: (ctx) => {
                const value = Number(ctx.parsed) || 0;
                const pct = data.total ? ((value / data.total) * 100).toFixed(1) : '0.0';
                return ` ${ctx.label}: ${value} (${pct}%)`;
              }
            }
          })
        }
      }
    });
  }

  // ── Monthly trend ─────────────────────────────────────────────────────
  const monthlyCanvas = chartOf('monthlyBar');
  if (monthlyCanvas) {
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
                    'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const values = data.monthly.map(Number);
    const peak = Math.max.apply(null, values.concat([0]));
    new Chart(monthlyCanvas, {
      type: 'line',
      plugins: [barValueLabels],
      data: {
        labels: months,
        datasets: [{
          label: 'Incidents',
          data: values,
          borderColor: C.primary,
          borderWidth: 2.5,
          tension: 0.38,
          fill: true,
          backgroundColor: (context) => {
            const chart = context.chart;
            const area = chart.chartArea;
            if (!area) return 'rgba(14,107,91,.10)';
            const gradient = chart.ctx.createLinearGradient(0, area.top, 0, area.bottom);
            gradient.addColorStop(0, 'rgba(20,138,117,.28)');
            gradient.addColorStop(1, 'rgba(20,138,117,0)');
            return gradient;
          },
          pointRadius: values.map((v) => v === peak && peak > 0 ? 5 : 3),
          pointHoverRadius: 6,
          pointBackgroundColor: values.map((v) => v === peak && peak > 0 ? C.warn : C.primary),
          pointBorderColor: C.card,
          pointBorderWidth: 2
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 750, easing: 'easeOutQuart' },
        interaction: { intersect: false, mode: 'index' },
        layout: { padding: { top: 18 } },
        plugins: {
          legend: { display: false },
          tooltip: Object.assign({}, tooltip, {
            callbacks: { label: (ctx) => ` ${ctx.parsed.y} incident(s)` }
          }),
          barValueLabels: { color: C.text }
        },
        scales: {
          x: Object.assign({}, axis, { grid: { display: false } }),
          y: Object.assign({}, axis, {
            beginAtZero: true,
            ticks: Object.assign({}, axis.ticks, { precision: 0, stepSize: 1 })
          })
        }
      }
    });
  }

  // ── Case status ───────────────────────────────────────────────────────
  const statusCanvas = chartOf('statusChart');
  if (statusCanvas) {
    const STATUS_ORDER = ['Open', 'Ongoing', 'Resolved', 'Closed'];
    const extraStatus = Object.keys(data.status).filter((k) => !STATUS_ORDER.includes(k));
    const labels = STATUS_ORDER.concat(extraStatus)
      .filter((k) => Object.prototype.hasOwnProperty.call(data.status, k));
    const values = labels.map((l) => Number(data.status[l]) || 0);
    const total = values.reduce((a, b) => a + b, 0);
    const statusColors = { Open: '#1d4ed8', Ongoing: '#b45309', Resolved: '#15803d', Closed: '#64748b' };
    new Chart(statusCanvas, {
      type: 'doughnut',
      plugins: [centerText],
      data: {
        labels,
        datasets: [{
          data: values,
          backgroundColor: labels.map((l) => statusColors[l] || '#94a3b8'),
          borderColor: C.card,
          borderWidth: 3,
          hoverOffset: 6
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '70%',
        animation: { duration: 650, easing: 'easeOutQuart' },
        plugins: {
          centerText: { text: total, sub: 'cases', color: C.text, subColor: C.muted },
          legend: {
            position: 'bottom',
            labels: { usePointStyle: true, pointStyle: 'circle', boxWidth: 8,
                      boxHeight: 8, padding: 10, color: C.muted, font: { size: 10 } }
          },
          tooltip
        }
      }
    });
  }

  // ── Severity profile ──────────────────────────────────────────────────
  const sevCanvas = chartOf('sevChart');
  if (sevCanvas) {
    const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low'];
    const extraSev = Object.keys(data.severity).filter((k) => !SEV_ORDER.includes(k));
    const labels = SEV_ORDER.concat(extraSev)
      .filter((k) => Object.prototype.hasOwnProperty.call(data.severity, k));
    const values = labels.map((l) => Number(data.severity[l]) || 0);
    const sevColors = { Critical: '#b91c1c', High: '#c2410c', Medium: '#d97706', Low: '#15803d' };
    new Chart(sevCanvas, {
      type: 'bar',
      plugins: [barValueLabels],
      data: {
        labels,
        datasets: [{
          data: values,
          backgroundColor: labels.map((l) => sevColors[l] || '#64748b'),
          borderRadius: 7,
          borderSkipped: false,
          maxBarThickness: 22
        }]
      },
      options: {
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 600, easing: 'easeOutQuart' },
        layout: { padding: { right: 22 } },
        plugins: {
          legend: { display: false },
          tooltip: Object.assign({}, tooltip, {
            callbacks: { label: (ctx) => ` ${ctx.parsed.x} case(s)` }
          }),
          barValueLabels: { color: C.text }
        },
        scales: {
          x: Object.assign({}, axis, {
            beginAtZero: true,
            ticks: Object.assign({}, axis.ticks, { precision: 0, stepSize: 1 })
          }),
          y: Object.assign({}, axis, { grid: { display: false } })
        }
      }
    });
  }

  // ── Heatmap ───────────────────────────────────────────────────────────
  const heatmap = document.getElementById('heatmap');
  if (heatmap) {
    const values = data.zoneData.map(Number);
    const max = Math.max.apply(null, values.concat([1]));
    const levelFor = (pct) => pct >= 70 ? 'critical' : pct >= 45 ? 'high' : pct >= 20 ? 'medium' : pct > 0 ? 'low' : 'clear';
    heatmap.innerHTML = data.zones.map((zone, i) => {
      const value = values[i] || 0;
      const pct = (value / max) * 100;
      const level = levelFor(pct);
      const label = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', clear: 'Clear' }[level];
      return '<div class="zone-cell ts-heat-' + level + '" title="' + zone + ': ' + value + ' incident(s)">' +
        '<span class="zc">' + value + '</span>' +
        '<span class="zn">' + zone + '</span>' +
        '<span class="zl">' + label + '</span>' +
        '</div>';
    }).join('');
  }

  const legend = document.getElementById('legend');
  if (legend) {
    legend.innerHTML = [
      ['Critical', 'critical'], ['High', 'high'], ['Medium', 'medium'],
      ['Low', 'low'], ['Clear', 'clear']
    ].map((item) =>
      '<span class="ts-heat-chip ts-heat-' + item[1] + '"><i></i>' + item[0] + '</span>'
    ).join('');
  }
  // ── Theme changes ─────────────────────────────────────────────────────
  // Re-read the palette and repaint the value labels, donut centres, legend
  // text and slice borders. update('none') avoids the blank/re-animate flash.
  document.addEventListener('ts:themechange', () => {
    refreshPalette();
    Object.values(Chart.instances || {}).forEach((chart) => {
      const opts = chart.options || {};
      const plugins = opts.plugins || {};
      if (plugins.barValueLabels) plugins.barValueLabels.color = C.text;
      if (plugins.centerText) {
        plugins.centerText.color = C.text;
        plugins.centerText.subColor = C.muted;
      }
      if (plugins.legend && plugins.legend.labels) plugins.legend.labels.color = C.muted;
      const ds = chart.data && chart.data.datasets && chart.data.datasets[0];
      if (ds) {
        if (chart.config.type === 'doughnut' && ds.borderColor !== undefined) ds.borderColor = C.card;
        if (ds.pointBorderColor !== undefined) ds.pointBorderColor = C.card;
      }
      try { chart.update('none'); } catch {}
    });
  });
})();
