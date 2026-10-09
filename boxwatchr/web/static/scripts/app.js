(function () {
    "use strict";

    function getCookie(name) {
        var match = document.cookie.match(new RegExp("(?:^|; )" + name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "=([^;]*)"));
        return match ? decodeURIComponent(match[1]) : null;
    }

    function setCookie(name, value, days) {
        var expires = new Date(Date.now() + days * 864e5).toUTCString();
        document.cookie = name + "=" + encodeURIComponent(value) + "; expires=" + expires + "; path=/; SameSite=Strict";
    }

    document.addEventListener("submit", function (e) {
        var form = e.target;
        var message = (e.submitter && e.submitter.dataset.confirm) || (form.dataset && form.dataset.confirm);
        if (message && !window.confirm(message)) {
            e.preventDefault();
            e.stopImmediatePropagation();
        }
    });

    if (!document.getElementById("toast-template") || !document.querySelector(".app-shell")) return;

    fetch("/api/version/check", { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
            if (!data || !data.update_available || !window.bwToast) return;
            var latest = data.latest;
            if (getCookie("bw_skip_version") === latest) return;

            var el = window.bwToast("Update " + latest + " available.", "info", true);
            if (!el) return;
            if (data.release_notes) {
                var notes = document.createElement("div");
                notes.className = "update-toast-notes";
                notes.textContent = data.release_notes;
                el.querySelector(".toast-text").appendChild(notes);
            }
            el.querySelector(".btn-close").addEventListener("click", function () {
                setCookie("bw_skip_version", latest, 30);
            });
        })
        .catch(function () {});
}());
