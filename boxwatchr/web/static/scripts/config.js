(function () {
    var testBtn = document.getElementById("test-btn");
    var statusEl = document.getElementById("test-status");
    var folderSel = document.getElementById("imap_folder");
    var form = testBtn.form;
    var host = document.getElementById("imap_host");
    var port = document.getElementById("imap_port");
    var tls = document.getElementById("tls_mode");
    var username = document.getElementById("imap_username");
    var password = document.getElementById("imap_password");

    function updateConnectionFields() {
        var manual = form.elements.connection.value === "password";
        [host, port, tls, password].forEach(function (field) { field.disabled = !manual; });
        if (password.hasAttribute("data-required")) {
            folderSel.disabled = !manual;
            document.getElementById("poll_interval").disabled = !manual;
        }
        form.querySelectorAll("details.oauth-only input").forEach(function (field) { field.disabled = manual; });
        host.required = manual;
        password.required = manual && password.hasAttribute("data-required");
        username.type = manual ? "text" : "email";
        statusEl.textContent = "";
    }

    form.querySelectorAll('input[name="connection"]').forEach(function (radio) {
        radio.addEventListener("change", updateConnectionFields);
    });
    form.addEventListener("invalid", function (event) {
        var details = event.target.closest("details");
        if (details) details.open = true;
    }, true);
    updateConnectionFields();

    function populateSelect(sel, folders, currentVal) {
        sel.replaceChildren();
        folders.forEach(function (f) {
            var opt = document.createElement("option");
            opt.value = f;
            opt.textContent = f;
            if (f === currentVal) opt.selected = true;
            sel.appendChild(opt);
        });
    }

    testBtn.addEventListener("click", function () {
        statusEl.textContent = "Testing...";
        statusEl.className = "small ms-2 text-secondary";
        testBtn.disabled = true;

        var currentFolder = folderSel.options[folderSel.selectedIndex] ? folderSel.options[folderSel.selectedIndex].value : "";
        var csrfToken = document.querySelector("meta[name='csrf-token']").getAttribute("content");

        var provider = form.elements.connection.value;
        var payload = { username: username.value, account_id: testBtn.dataset.accountId };
        if (provider === "password") {
            payload.host = host.value;
            payload.port = port.value;
            payload.password = password.value;
            payload.tls_mode = tls.value;
            payload.use_stored = !payload.password;
        } else {
            payload.auth_type = "oauth2";
            payload.oauth_provider = provider;
        }

        fetch("/api/test-imap", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
            body: JSON.stringify(payload)
        })
        .then(function (r) { return r.json(); })
        .then(function (data) {
            testBtn.disabled = false;
            if (data.success) {
                populateSelect(folderSel, data.folders, currentFolder);
                statusEl.textContent = "Connected. Folder list updated.";
                statusEl.className = "small ms-2 text-success";
            } else {
                statusEl.textContent = data.error || "Connection failed.";
                statusEl.className = "small ms-2 text-danger";
            }
        })
        .catch(function (e) {
            testBtn.disabled = false;
            statusEl.textContent = "Request failed: " + e;
            statusEl.className = "small ms-2 text-danger";
        });
    });
}());
