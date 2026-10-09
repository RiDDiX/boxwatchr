// Flash messages arrive as toasts; bwToast() shows one from script.
(function () {
    "use strict";
    var ICONS = {
        success: "bi-check-circle-fill",
        danger: "bi-x-octagon-fill",
        warning: "bi-exclamation-triangle-fill",
        info: "bi-info-circle-fill"
    };

    function show(el, autohide) {
        if (!window.bootstrap) return;
        bootstrap.Toast.getOrCreateInstance(el, { autohide: autohide, delay: 7000 }).show();
    }

    window.bwToast = function (message, category, keep) {
        var stack = document.getElementById("toast-stack");
        var tpl = document.getElementById("toast-template");
        if (!stack || !tpl) return null;
        var cat = ICONS[category] ? category : "info";
        var el = tpl.content.firstElementChild.cloneNode(true);
        el.classList.add("bw-toast-" + cat);
        el.setAttribute("role", cat === "danger" || cat === "warning" ? "alert" : "status");
        el.querySelector(".bi").className = "bi " + ICONS[cat];
        el.querySelector(".toast-text").textContent = message;
        el.addEventListener("hidden.bs.toast", function () { el.remove(); });
        stack.appendChild(el);
        show(el, !keep && cat !== "danger");
        return el;
    };

    document.addEventListener("DOMContentLoaded", function () {
        document.querySelectorAll(".toast[data-flash]").forEach(function (el) {
            el.classList.remove("show");
            show(el, el.dataset.autohide !== "false");
        });
    });
}());
