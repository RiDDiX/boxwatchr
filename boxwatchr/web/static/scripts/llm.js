(function () {
    var csrfToken = document.querySelector("meta[name='csrf-token']").getAttribute("content");
    var loginBtn = document.getElementById("codex-login-btn");
    var testBtn = document.getElementById("llm-test-btn");
    var testStatus = document.getElementById("llm-test-status");

    function post(path) {
        return fetch(path, { method: "POST", headers: { "X-CSRF-Token": csrfToken } })
            .then(function (r) { return r.json(); });
    }

    if (loginBtn) {
        var box = document.getElementById("codex-login");
        var status = document.getElementById("codex-status");
        var started = 0;

        function done(text) {
            box.hidden = true;
            loginBtn.disabled = false;
            status.textContent = text;
        }

        function poll() {
            if (Date.now() - started > 15 * 60 * 1000) {
                done("sign-in timed out");
                return;
            }
            fetch("/settings/processing/codex-login")
                .then(function (r) { return r.json(); })
                .then(function (data) {
                    if (data.pending) setTimeout(poll, 3000);
                    else done(data.error || data.status);
                })
                .catch(function () { setTimeout(poll, 10000); });
        }

        loginBtn.addEventListener("click", function () {
            loginBtn.disabled = true;
            status.textContent = "starting sign-in...";
            post("/settings/processing/codex-login")
                .then(function (data) {
                    if (data.error) {
                        done(data.error);
                        return;
                    }
                    var link = document.getElementById("codex-login-url");
                    link.href = data.url;
                    link.textContent = data.url;
                    document.getElementById("codex-login-code").textContent = data.code;
                    box.hidden = false;
                    status.textContent = "waiting for the sign-in";
                    started = Date.now();
                    setTimeout(poll, 3000);
                })
                .catch(function () { done("The sign-in could not be started."); });
        });
    }

    testBtn.addEventListener("click", function () {
        testBtn.disabled = true;
        testStatus.className = "small ms-2 text-secondary";
        testStatus.textContent = "Asking the model, this can take up to a minute...";
        post("/settings/processing/llm-test")
            .then(function (data) {
                testStatus.className = "small ms-2 " + (data.error ? "text-danger" : "text-success");
                testStatus.textContent = data.error || "Verdict: " + data.verdict + (data.reason ? " (" + data.reason + ")" : "");
            })
            .catch(function () {
                testStatus.className = "small ms-2 text-danger";
                testStatus.textContent = "The test request failed.";
            })
            .finally(function () { testBtn.disabled = false; });
    });
})();
