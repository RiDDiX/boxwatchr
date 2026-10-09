document.addEventListener("DOMContentLoaded", function() {
    // Export overlay
    var exportBtn = document.getElementById("export-btn");
    var exportOverlay = document.getElementById("export-overlay");
    var exportClose = document.getElementById("export-close");
    var exportTextarea = document.getElementById("export-json-text");

    if (exportBtn && exportOverlay) {
        exportBtn.addEventListener("click", function() {
            exportOverlay.classList.remove("d-none");
        });
        exportClose.addEventListener("click", function() {
            exportOverlay.classList.add("d-none");
        });
        exportTextarea.addEventListener("click", function() {
            this.select();
        });
    }

    // Import overlay
    var importBtn = document.getElementById("import-btn");
    var importOverlay = document.getElementById("import-overlay");
    var importCancel = document.getElementById("import-cancel");

    if (importBtn && importOverlay) {
        importBtn.addEventListener("click", function() {
            importOverlay.classList.remove("d-none");
        });
        importCancel.addEventListener("click", function() {
            importOverlay.classList.add("d-none");
        });
    }

    // Delete confirmation overlay
    var deleteOverlay = document.getElementById("delete-overlay");
    var deleteCancel = document.getElementById("delete-cancel");
    var deleteConfirm = document.getElementById("delete-confirm");
    var pendingDeleteForm = null;

    document.querySelectorAll("form[action*='/delete']").forEach(function(form) {
        form.addEventListener("submit", function(e) {
            e.preventDefault();
            pendingDeleteForm = this;
            deleteOverlay.querySelector(".overlay-rule-name").textContent = this.dataset.ruleName;
            deleteOverlay.classList.remove("d-none");
        });
    });

    if (deleteCancel) {
        deleteCancel.addEventListener("click", function() {
            deleteOverlay.classList.add("d-none");
            pendingDeleteForm = null;
        });
    }

    if (deleteConfirm) {
        deleteConfirm.addEventListener("click", function() {
            if (pendingDeleteForm) {
                pendingDeleteForm.submit();
            }
        });
    }

    // Run confirmation overlay
    var runOverlay = document.getElementById("run-overlay");
    var runCancel = document.getElementById("run-cancel");
    var runConfirm = document.getElementById("run-confirm");
    var runProgressOverlay = document.getElementById("run-progress-overlay");
    var pendingRunForm = null;

    document.querySelectorAll("form[action*='/run']").forEach(function(form) {
        form.addEventListener("submit", function(e) {
            e.preventDefault();
            pendingRunForm = this;
            runOverlay.querySelector(".overlay-rule-name").textContent = this.dataset.ruleName;
            runOverlay.classList.remove("d-none");
        });
    });

    if (runCancel) {
        runCancel.addEventListener("click", function() {
            runOverlay.classList.add("d-none");
            pendingRunForm = null;
        });
    }

    if (runConfirm) {
        runConfirm.addEventListener("click", function() {
            if (pendingRunForm) {
                runOverlay.classList.add("d-none");
                runProgressOverlay.classList.remove("d-none");
                pendingRunForm.submit();
            }
        });
    }
});

// Drag ordering: grab a rule by its handle, drop it above or below another.
document.addEventListener("DOMContentLoaded", function() {
    var list = document.getElementById("rule-list");
    var form = document.getElementById("reorder-form");
    if (!list || !form) return;
    var dragged = null;

    function cards() {
        return Array.prototype.slice.call(list.querySelectorAll(".rule-row"));
    }

    function clearMarks() {
        cards().forEach(function(card) { card.classList.remove("drop-before", "drop-after"); });
    }

    function save() {
        var data = new FormData(form);
        cards().forEach(function(card) { data.append("rule_id", card.dataset.ruleId); });
        fetch(form.action, {
            method: "POST",
            body: data,
            credentials: "same-origin",
            headers: { "Accept": "application/json" }
        }).then(function(r) {
            if (!r.ok) throw new Error(String(r.status));
            if (window.bwToast) window.bwToast("Rule order saved.", "success");
            // Numbers and the up/down buttons follow the new order after a reload.
            setTimeout(function() { window.location.reload(); }, 600);
        }).catch(function() {
            if (window.bwToast) window.bwToast("Could not save the new order. Reload the page and try again.", "danger");
        });
    }

    list.addEventListener("mousedown", function(e) {
        var handle = e.target.closest(".drag-handle");
        if (handle) handle.closest(".rule-row").setAttribute("draggable", "true");
    });

    list.addEventListener("dragstart", function(e) {
        dragged = e.target.closest(".rule-row");
        if (!dragged) return;
        dragged.classList.add("dragging");
        e.dataTransfer.effectAllowed = "move";
        e.dataTransfer.setData("text/plain", dragged.dataset.ruleId);
    });

    list.addEventListener("dragover", function(e) {
        var over = e.target.closest(".rule-row");
        if (!dragged || !over || over === dragged) return;
        e.preventDefault();
        clearMarks();
        var box = over.getBoundingClientRect();
        over.classList.add(e.clientY < box.top + box.height / 2 ? "drop-before" : "drop-after");
    });

    list.addEventListener("drop", function(e) {
        var over = e.target.closest(".rule-row");
        if (!dragged || !over || over === dragged) return;
        e.preventDefault();
        var before = over.classList.contains("drop-before");
        clearMarks();
        list.insertBefore(dragged, before ? over : over.nextSibling);
        save();
    });

    list.addEventListener("dragend", function() {
        if (dragged) {
            dragged.classList.remove("dragging");
            dragged.removeAttribute("draggable");
        }
        dragged = null;
        clearMarks();
    });
});
