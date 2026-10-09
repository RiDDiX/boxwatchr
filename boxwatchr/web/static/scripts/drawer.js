// Links with data-drawer open their page in the side drawer (an iframe in
// embed mode) instead of navigating. Modifier clicks still open normally.
(function () {
    "use strict";
    var drawer = document.getElementById("detail-drawer");
    if (!drawer || !window.bootstrap) return;
    var frame = drawer.querySelector("iframe");
    var full = drawer.querySelector("[data-drawer-full]");
    var title = drawer.querySelector(".offcanvas-title");
    var panel = bootstrap.Offcanvas.getOrCreateInstance(drawer);

    function embedUrl(href) {
        var url = new URL(href, window.location.href);
        url.searchParams.set("embed", "1");
        return url.pathname + url.search;
    }

    function open(link) {
        document.querySelectorAll("tr.is-current").forEach(function (tr) { tr.classList.remove("is-current"); });
        var row = link.closest("tr");
        if (row) row.classList.add("is-current");
        frame.src = embedUrl(link.href);
        full.href = link.href;
        title.textContent = link.dataset.drawerTitle || "Details";
        panel.show();
    }

    document.addEventListener("click", function (e) {
        var link = e.target.closest && e.target.closest("a[data-drawer]");
        if (!link || e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) return;
        e.preventDefault();
        open(link);
    });

    // keep the "open full page" link on what the drawer shows
    frame.addEventListener("load", function () {
        try {
            var url = new URL(frame.contentWindow.location.href);
            url.searchParams.delete("embed");
            full.href = url.pathname + url.search;
        } catch (err) {
            // not same-origin; leave the link as it was
        }
    });

    drawer.addEventListener("hidden.bs.offcanvas", function () {
        frame.src = "about:blank";
    });
}());
