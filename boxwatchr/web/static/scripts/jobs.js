// Live progress for running jobs ([data-job-poll]); the page reloads once
// a job is done so the server renders the results.
(function () {
    "use strict";

    document.querySelectorAll("[data-job-poll][data-job-active='1']").forEach(function (el) {
        var url = "/rescan/jobs/" + encodeURIComponent(el.dataset.jobPoll) + ".json";
        var status = el.querySelector("[data-job-status]");
        var bar = el.querySelector("[data-job-bar]");
        var count = el.querySelector("[data-job-count]");

        function poll() {
            fetch(url, { headers: { "Accept": "application/json" } })
                .then(function (r) { return r.ok ? r.json() : null; })
                .then(function (job) {
                    if (!job) return;
                    if (status) status.textContent = job.status;
                    if (count) count.textContent = job.progress + " / " + job.total;
                    if (bar) {
                        bar.style.width = job.percent + "%";
                        bar.parentElement.setAttribute("aria-valuenow", String(job.percent));
                    }
                    if (job.active) {
                        window.setTimeout(poll, 2000);
                    } else {
                        window.location.reload();
                    }
                })
                .catch(function () { window.setTimeout(poll, 5000); });
        }
        window.setTimeout(poll, 1000);
    });
}());
