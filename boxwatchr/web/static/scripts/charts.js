// Chart.js helpers. Colours come from the CSS tokens so both themes match.
// Without Chart.js (vendor file missing) the charts stay as their fallback text.
(function () {
    "use strict";

    function token(name) {
        return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    }

    function palette() {
        var out = [];
        for (var i = 1; i <= 7; i++) out.push(token("--chart-" + i));
        return out;
    }

    var charts = [];

    function base() {
        return {
            responsive: true,
            maintainAspectRatio: false,
            animation: { duration: 250 },
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: token("--bw-surface-3"),
                    titleColor: token("--bw-text"),
                    bodyColor: token("--bw-text"),
                    borderColor: token("--bw-border-strong"),
                    borderWidth: 1
                }
            }
        };
    }

    function axes() {
        var tick = { color: token("--bw-text-faint"), font: { size: 11 } };
        var grid = { color: token("--chart-grid") };
        return {
            x: { stacked: true, ticks: tick, grid: { display: false }, border: { display: false } },
            y: { stacked: true, beginAtZero: true, ticks: Object.assign({ precision: 0 }, tick), grid: grid, border: { display: false } }
        };
    }

    function ready(canvas) {
        if (!canvas || !window.Chart) return false;
        var fallback = canvas.parentElement.querySelector(".chart-fallback");
        if (fallback) fallback.hidden = true;
        canvas.hidden = false;
        return true;
    }

    window.bwCharts = {
        palette: palette,
        available: function () { return !!window.Chart; },

        stackedBars: function (canvas, labels, series) {
            if (!ready(canvas)) return null;
            var colors = palette();
            var cfg = {
                type: "bar",
                data: {
                    labels: labels,
                    datasets: series.map(function (s, i) {
                        return {
                            label: s.label,
                            data: s.data,
                            backgroundColor: s.color || colors[i % colors.length],
                            borderRadius: 3,
                            maxBarThickness: 28
                        };
                    })
                },
                options: Object.assign(base(), { scales: axes() })
            };
            cfg.options.plugins.legend = { display: false };
            var chart = new Chart(canvas, cfg);
            charts.push(chart);
            return chart;
        },

        doughnut: function (canvas, labels, values, colorIndexes) {
            if (!ready(canvas)) return null;
            var colors = palette();
            var chart = new Chart(canvas, {
                type: "doughnut",
                data: {
                    labels: labels,
                    datasets: [{
                        data: values,
                        backgroundColor: labels.map(function (_l, i) {
                            return colorIndexes ? colors[(colorIndexes[i] - 1) % colors.length] : colors[i % colors.length];
                        }),
                        borderColor: token("--bw-surface"),
                        borderWidth: 2
                    }]
                },
                options: Object.assign(base(), { cutout: "68%" })
            });
            charts.push(chart);
            return chart;
        },

        destroyAll: function () {
            charts.forEach(function (c) { c.destroy(); });
            charts = [];
        }
    };
}());
