// Draws the dashboard charts from /api/stats; everything else on the page
// is rendered by the server.
(function () {
    "use strict";
    var root = document.getElementById("dashboard");
    if (!root || !window.bwCharts || !window.bwCharts.available()) return;
    var data = null;

    function css(name) {
        return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    }

    function draw() {
        if (!data) return;
        window.bwCharts.destroyAll();
        var labels = data.short_labels;
        window.bwCharts.stackedBars(document.getElementById("volume-chart"), labels, [
            { label: "spam", data: data.volume.spam, color: css("--chart-2") },
            { label: "ham", data: data.volume.ham, color: css("--chart-3") },
            { label: "shadow", data: data.volume.shadow, color: css("--chart-5") },
            { label: "pending / other", data: data.volume.other, color: css("--chart-7") }
        ]);
        if (data.actions.length) {
            window.bwCharts.doughnut(
                document.getElementById("actions-chart"),
                data.actions.map(function (a) { return a.label; }),
                data.actions.map(function (a) { return a.count; }),
                data.actions.map(function (a) { return a.color; })
            );
        }
    }

    fetch(root.dataset.statsUrl, { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (json) {
            data = json;
            draw();
        })
        .catch(function () {});

    // Chart colours come from the theme tokens.
    document.addEventListener("bw:theme", function () { requestAnimationFrame(draw); });
}());
