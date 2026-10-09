// Bulk actions run as jobs: post the selection, then follow the jobs and
// list what happened to each message.
(function () {
    "use strict";
    var modalEl = document.getElementById("bulk-result");
    if (!modalEl || !window.fetch || !window.bootstrap) return;
    var modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    var statusEl = modalEl.querySelector("[data-bulk-status]");
    var bar = modalEl.querySelector("[data-bulk-progress]");
    var list = modalEl.querySelector("[data-bulk-items]");
    var FINISHED = { done: true, failed: true, cancelled: true, stopped: true };

    modalEl.querySelector("[data-bulk-reload]").addEventListener("click", function () {
        window.location.reload();
    });

    function line(text, tone) {
        var li = document.createElement("li");
        li.className = "py-1 border-bottom" + (tone ? " text-" + tone : "");
        li.textContent = text;
        list.appendChild(li);
    }

    function showResult(job) {
        if (job.error) line(job.error, "danger");
        var result = job.result;
        var items = result && (Array.isArray(result) ? result : result.items);
        if (Array.isArray(items)) {
            items.forEach(function (item) {
                var ok = item.ok !== false && !item.error;
                var label = item.subject || item.sender || item.email_id || item.id || "";
                line((ok ? "ok: " : "failed: ") + label + (item.message || item.error ? " (" + (item.message || item.error) + ")" : ""),
                     ok ? null : "danger");
            });
        } else if (result && typeof result === "object") {
            Object.keys(result).forEach(function (key) { line(key + ": " + JSON.stringify(result[key])); });
        }
    }

    function follow(jobs) {
        var pending = jobs.slice();
        var states = {};
        function tick() {
            Promise.all(pending.map(function (id) {
                return fetch("/emails/bulk/" + encodeURIComponent(id), { credentials: "same-origin" })
                    .then(function (r) { return r.ok ? r.json() : { id: id, status: "failed", error: "status unknown" }; });
            })).then(function (rows) {
                var done = 0;
                var total = 0;
                rows.forEach(function (job) {
                    states[job.id] = job;
                    done += job.progress || 0;
                    total += job.total || 0;
                });
                if (total) bar.style.width = Math.round(done * 100 / total) + "%";
                pending = rows.filter(function (job) { return !FINISHED[job.status]; }).map(function (job) { return job.id; });
                if (pending.length) {
                    statusEl.textContent = "Working: " + done + " of " + (total || "?") + " done.";
                    setTimeout(tick, 1000);
                    return;
                }
                bar.style.width = "100%";
                statusEl.textContent = "Finished.";
                jobs.forEach(function (id) { if (states[id]) showResult(states[id]); });
            }).catch(function () {
                statusEl.textContent = "Lost track of the job. Check the Rescan page.";
            });
        }
        tick();
    }

    document.addEventListener("submit", function (e) {
        var form = e.target;
        if (!form.matches || !form.matches("[data-bulk-form]") || e.defaultPrevented) return;
        e.preventDefault();
        var data = new FormData(form);
        if (e.submitter && e.submitter.name) data.append(e.submitter.name, e.submitter.value);
        list.replaceChildren();
        bar.style.width = "0%";
        statusEl.textContent = "Queuing...";
        modal.show();
        fetch(form.action, {
            method: "POST",
            body: data,
            credentials: "same-origin",
            headers: { "Accept": "application/json" }
        }).then(function (r) {
            return r.json()
                .catch(function () { return { error: "Refused (HTTP " + r.status + "). Reload the page and try again." }; })
                .then(function (json) { return { ok: r.ok, json: json }; });
        }).then(function (res) {
            if (!res.ok) {
                statusEl.textContent = res.json.error || "The action was refused.";
                return;
            }
            statusEl.textContent = res.json.message;
            follow(res.json.jobs || []);
        }).catch(function () {
            statusEl.textContent = "Could not reach boxwatchr.";
        });
    });
}());
