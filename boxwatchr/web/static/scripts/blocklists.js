(function () {
    "use strict";

    // While a refresh runs, poll the status and reload once it is done.
    var root = document.getElementById("blocklists");
    if (!root || root.dataset.busy !== "1") return;

    function poll() {
        fetch("/blocklists/status.json", { credentials: "same-origin" })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (data) {
                if (!data) {
                    setTimeout(poll, 5000);
                    return;
                }
                if (!data.busy) {
                    window.location.replace("/blocklists");
                    return;
                }
                data.sources.forEach(function (s) {
                    var cell = root.querySelector("[data-status-for=\"" + CSS.escape(s.id) + "\"]");
                    if (cell) cell.textContent = s.running ? "refreshing..." : (s.last_status || "not fetched yet");
                });
                setTimeout(poll, 3000);
            })
            .catch(function () { setTimeout(poll, 5000); });
    }

    setTimeout(poll, 2000);
}());
