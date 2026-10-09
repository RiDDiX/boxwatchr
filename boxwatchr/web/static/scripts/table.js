// Row selection for tables with a bulk bar: [data-select-all] toggles the
// row checkboxes of its table; [data-bulk-bar] shows while any is checked.
(function () {
    "use strict";

    function scope(el) {
        return el.closest("form") || document;
    }

    function update(container) {
        var boxes = container.querySelectorAll("input[data-row-check]");
        var checked = 0;
        boxes.forEach(function (box) {
            var tr = box.closest("tr");
            if (tr) tr.classList.toggle("is-selected", box.checked);
            if (box.checked) checked += 1;
        });
        var all = container.querySelector("input[data-select-all]");
        if (all) {
            all.checked = checked > 0 && checked === boxes.length;
            all.indeterminate = checked > 0 && checked < boxes.length;
        }
        var bar = container.querySelector("[data-bulk-bar]");
        if (bar) bar.hidden = checked === 0;
        container.querySelectorAll("[data-selected-count]").forEach(function (el) {
            el.textContent = String(checked);
        });
    }

    document.addEventListener("change", function (e) {
        var t = e.target;
        if (t.matches && t.matches("input[data-select-all]")) {
            scope(t).querySelectorAll("input[data-row-check]").forEach(function (box) { box.checked = t.checked; });
            update(scope(t));
        } else if (t.matches && t.matches("input[data-row-check]")) {
            update(scope(t));
        }
    });

    document.addEventListener("DOMContentLoaded", function () {
        document.querySelectorAll("input[data-select-all]").forEach(function (all) { update(scope(all)); });
    });
}());
