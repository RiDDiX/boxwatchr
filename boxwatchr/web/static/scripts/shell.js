// Top bar search, keyboard shortcuts and row navigation.
(function () {
    "use strict";

    function typing(el) {
        if (!el) return false;
        var tag = el.tagName;
        return el.isContentEditable || tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    }

    // ---------------- Global search ----------------

    var input = document.getElementById("global-search");
    var box = document.getElementById("search-results");
    var options = document.getElementById("search-options");
    var status = document.getElementById("search-status");
    var timer = null;
    var seq = 0;
    var active = -1;

    function items() {
        return options ? Array.prototype.slice.call(options.querySelectorAll(".search-item")) : [];
    }

    function closeResults() {
        if (!box) return;
        clearTimeout(timer);
        seq += 1;
        box.hidden = true;
        input.setAttribute("aria-expanded", "false");
        input.removeAttribute("aria-activedescendant");
        status.textContent = "";
        active = -1;
    }

    function setActive(index) {
        var list = items();
        list.forEach(function (el, i) {
            el.classList.toggle("active", i === index);
            el.setAttribute("aria-selected", i === index ? "true" : "false");
        });
        active = index;
        if (list[index]) {
            input.setAttribute("aria-activedescendant", list[index].id);
            list[index].scrollIntoView({ block: "nearest" });
        }
    }

    function render(data) {
        options.replaceChildren();
        var groups = (data && data.groups) || [];
        var count = 0;
        groups.forEach(function (group) {
            if (!group.items || !group.items.length) return;
            var groupEl = document.createElement("div");
            groupEl.setAttribute("role", "group");
            groupEl.setAttribute("aria-label", group.label);
            var label = document.createElement("div");
            label.className = "search-group";
            label.setAttribute("aria-hidden", "true");
            label.textContent = group.label;
            groupEl.appendChild(label);
            options.appendChild(groupEl);
            group.items.forEach(function (item) {
                var a = document.createElement("a");
                a.className = "search-item";
                a.href = item.url;
                a.id = "search-option-" + count;
                a.tabIndex = -1;
                a.setAttribute("role", "option");
                a.setAttribute("aria-selected", "false");
                a.textContent = item.title;
                if (item.detail) {
                    var small = document.createElement("small");
                    small.textContent = item.detail;
                    a.appendChild(small);
                }
                groupEl.appendChild(a);
                count += 1;
            });
        });
        options.hidden = count === 0;
        var empty = box.querySelector(".search-empty");
        empty.hidden = count > 0;
        status.textContent = count ? count + " search results." : empty.textContent;
        box.hidden = false;
        input.setAttribute("aria-expanded", count ? "true" : "false");
        active = -1;
    }

    function search() {
        var q = input.value.trim();
        if (q.length < 2) {
            closeResults();
            return;
        }
        var mine = ++seq;
        fetch(input.dataset.searchUrl + "?q=" + encodeURIComponent(q), { credentials: "same-origin" })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (data) { if (mine === seq && data) render(data); })
            .catch(function () {});
    }

    if (input && box) {
        input.addEventListener("input", function () {
            closeResults();
            timer = setTimeout(search, 180);
        });
        input.addEventListener("keydown", function (e) {
            var list = box.hidden ? [] : items();
            if (e.key === "ArrowDown" && list.length) {
                e.preventDefault();
                setActive((active + 1) % list.length);
            } else if (e.key === "ArrowUp" && list.length) {
                e.preventDefault();
                setActive(active <= 0 ? list.length - 1 : active - 1);
            } else if (e.key === "Enter" && active >= 0 && list[active]) {
                e.preventDefault();
                window.location.href = list[active].href;
            } else if (e.key === "Escape" && !box.hidden) {
                e.preventDefault();
                closeResults();
            } else if (e.key === "Tab") {
                closeResults();
            }
        });
        document.addEventListener("click", function (e) {
            if (!e.target.closest(".topbar-search")) closeResults();
        });
    }

    // ---------------- Row navigation (j / k / Enter / x) ----------------

    function rows() {
        var table = document.querySelector("[data-row-nav]");
        return table ? Array.prototype.slice.call(table.querySelectorAll("tbody tr[data-row]")) : [];
    }

    function moveRow(step) {
        var list = rows();
        if (!list.length) return;
        var index = list.findIndex(function (tr) { return tr.classList.contains("is-current"); });
        var next = index < 0 ? 0 : Math.min(Math.max(index + step, 0), list.length - 1);
        list.forEach(function (tr) { tr.classList.remove("is-current"); });
        list[next].classList.add("is-current");
        list[next].scrollIntoView({ block: "nearest" });
    }

    function currentRow() {
        return document.querySelector("[data-row-nav] tbody tr.is-current");
    }

    // ---------------- Shortcuts ----------------

    var pendingG = false;

    document.addEventListener("keydown", function (e) {
        if (e.ctrlKey || e.metaKey || e.altKey || typing(e.target)) return;
        var key = e.key;
        if (pendingG) {
            pendingG = false;
            var dest = { d: "/dashboard", e: "/emails", r: "/rules", q: "/quarantine", a: "/accounts" }[key];
            if (dest) {
                e.preventDefault();
                window.location.href = dest;
            }
            return;
        }
        if (key === "/" && input) {
            e.preventDefault();
            input.focus();
            input.select();
        } else if (key === "?") {
            var modal = document.getElementById("shortcuts-modal");
            if (modal && window.bootstrap) bootstrap.Modal.getOrCreateInstance(modal).toggle();
        } else if (key === "j" || key === "k") {
            e.preventDefault();
            moveRow(key === "j" ? 1 : -1);
        } else if (key === "Enter" && !e.target.closest("a, button, summary")) {
            var row = currentRow();
            var link = row && (row.querySelector("[data-row-link]") || row.querySelector("a[href]"));
            if (link) {
                e.preventDefault();
                link.click();
            }
        } else if (key === "x") {
            var cur = currentRow();
            var box2 = cur && cur.querySelector("input[type=checkbox]");
            if (box2) {
                box2.checked = !box2.checked;
                box2.dispatchEvent(new Event("change", { bubbles: true }));
            }
        } else if (key === "t" && window.bwToggleTheme) {
            window.bwToggleTheme();
        } else if (key === "g") {
            pendingG = true;
            setTimeout(function () { pendingG = false; }, 1200);
        }
    });
}());
