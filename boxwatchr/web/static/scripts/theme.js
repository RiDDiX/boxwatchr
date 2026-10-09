// Loaded in <head> so the saved theme applies before the first paint.
(function () {
    "use strict";
    var KEY = "bw-theme";
    var root = document.documentElement;

    function stored() {
        try {
            var value = window.localStorage.getItem(KEY);
            return value === "light" || value === "dark" ? value : null;
        } catch (e) {
            return null;
        }
    }

    function apply(theme) {
        root.setAttribute("data-bs-theme", theme);
        document.dispatchEvent(new CustomEvent("bw:theme", { detail: theme }));
    }

    apply(stored() || "dark");

    window.bwToggleTheme = function () {
        var next = root.getAttribute("data-bs-theme") === "light" ? "dark" : "light";
        try {
            window.localStorage.setItem(KEY, next);
        } catch (e) {
            // Private mode or storage disabled: the switch lasts for this page only.
        }
        apply(next);
    };

    document.addEventListener("click", function (e) {
        if (e.target.closest && e.target.closest("[data-theme-toggle]")) {
            window.bwToggleTheme();
        }
    });
}());
