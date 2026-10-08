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
        if (form.dataset && form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
            e.preventDefault();
        }
    });

    fetch("/api/version/check")
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
            if (!data || !data.update_available) return;

            var latest = data.latest;
            if (getCookie("bw_skip_version") === latest) return;

            var title = document.getElementById("update-toast-title");
            var body = document.getElementById("update-toast-body");
            if (!title || !body) return;

            title.textContent = "Update " + latest + " Available";

            body.replaceChildren();
            if (data.release_notes) {
                var notes = document.createElement("div");
                notes.className = "update-toast-notes";
                notes.textContent = data.release_notes;
                body.appendChild(notes);
            }

            var el = document.getElementById("update-toast");
            if (!el) return;

            var closeBtn = el.querySelector("[data-bs-dismiss=\"toast\"]");
            if (closeBtn) {
                closeBtn.addEventListener("click", function () {
                    setCookie("bw_skip_version", latest, 30);
                });
            }

            new bootstrap.Toast(el, { autohide: false }).show();
        })
        .catch(function () {});
}());
