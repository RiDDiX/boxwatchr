(function () {
    "use strict";

    var csrfToken = document.querySelector("meta[name='csrf-token']").getAttribute("content");

    function option(value, label) {
        var opt = document.createElement("option");
        opt.value = value;
        opt.textContent = label;
        return opt;
    }

    document.querySelectorAll("form[data-training-account]").forEach(function (form) {
        var select = form.querySelector("select[name='folder']");
        var status = form.querySelector(".folder-status");
        var buttons = form.querySelectorAll("button[type='submit']");

        fetch("/training/folders/" + encodeURIComponent(form.dataset.trainingAccount))
            .then(function (r) { return r.json(); })
            .then(function (data) {
                if (!data.folders || !data.folders.length) {
                    select.replaceChildren(option("", "no folders"));
                    status.textContent = data.error || "No folders found.";
                    return;
                }
                select.replaceChildren.apply(select, data.folders.map(function (f) { return option(f, f); }));
                select.disabled = false;
                buttons.forEach(function (b) { b.disabled = false; });
                status.textContent = "";
            })
            .catch(function () {
                select.replaceChildren(option("", "no folders"));
                status.textContent = "Could not load folders.";
            });
    });

    var tbody = document.getElementById("jobs-tbody");
    if (!tbody) return;

    var BADGES = { done: "text-bg-success", running: "text-bg-info", failed: "text-bg-danger" };

    function cell(tr, text, className) {
        var td = document.createElement("td");
        if (className) td.className = className;
        td.textContent = text;
        tr.appendChild(td);
        return td;
    }

    function cancelForm(job) {
        var form = document.createElement("form");
        form.method = "post";
        form.action = "/training/" + encodeURIComponent(job.id) + "/cancel";
        var token = document.createElement("input");
        token.type = "hidden";
        token.name = "_csrf_token";
        token.value = csrfToken;
        var btn = document.createElement("button");
        btn.type = "submit";
        btn.className = "btn btn-outline-danger btn-sm";
        btn.textContent = "Cancel";
        form.appendChild(token);
        form.appendChild(btn);
        return form;
    }

    function row(job) {
        var tr = document.createElement("tr");
        cell(tr, job.account_name);
        var code = document.createElement("code");
        code.textContent = job.folder;
        cell(tr, "").appendChild(code);
        cell(tr, job.learn_type);
        var progress = cell(tr, job.submitted + "/" + job.total + (job.failed ? " (" + job.failed + " failed)" : ""));
        if (job.last_error) {
            var err = document.createElement("div");
            err.className = "small text-danger text-break";
            err.textContent = "Last error: " + job.last_error;
            progress.appendChild(err);
        }
        cell(tr, String(job.already || 0));
        var badge = document.createElement("span");
        badge.className = "badge " + (BADGES[job.status] || "text-bg-secondary");
        badge.textContent = job.status;
        if (job.error) badge.title = job.error;
        cell(tr, "").appendChild(badge);
        cell(tr, job.started_at_str || "", "text-secondary small");
        var actions = cell(tr, "");
        if (job.status === "running") actions.appendChild(cancelForm(job));
        return tr;
    }

    function render(jobs) {
        if (!jobs.length) {
            var tr = document.createElement("tr");
            cell(tr, "no jobs yet", "text-secondary small").colSpan = 8;
            tbody.replaceChildren(tr);
            return;
        }
        tbody.replaceChildren.apply(tbody, jobs.map(row));
    }

    function refresh() {
        fetch("/training/jobs.json")
            .then(function (r) {
                if (!r.ok) throw new Error("status " + r.status);
                return r.json();
            })
            .then(render)
            .catch(function () {});
    }

    setInterval(refresh, 3000);
    refresh();
})();
