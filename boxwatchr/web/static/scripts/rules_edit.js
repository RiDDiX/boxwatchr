// Rule builder: operators and value inputs follow the kind of the chosen
// field (data-kind on its option: text, bool or number).
var OPERATORS = {
    text: [
        ["equals", "equals"], ["not_equals", "does not equal"], ["contains", "contains"],
        ["not_contains", "does not contain"], ["contains_any", "contains any of"],
        ["not_contains_any", "contains none of"], ["is_empty", "is empty"]
    ],
    number: [
        ["greater_than", "greater than"], ["less_than", "less than"],
        ["greater_than_or_equal", "greater than or equal"], ["less_than_or_equal", "less than or equal"]
    ],
    bool: [["equals", "equals"]]
};
var LIST_PLACEHOLDER = "a|b|c (separate with |)";

function setOptions(select, pairs) {
    select.replaceChildren();
    pairs.forEach(function(pair) {
        var option = document.createElement("option");
        option.value = pair[0];
        option.textContent = pair[1];
        select.appendChild(option);
    });
}

function fieldKind(select) {
    var option = select.selectedOptions[0];
    return (option && option.dataset.kind) || "text";
}

function onFieldChange(select) {
    var row = select.closest(".condition-row");
    var operatorSelect = row.querySelector(".cond-operator");
    var textInput = row.querySelector(".value-text");
    var boolSelect = row.querySelector(".value-bool");
    var hint = row.querySelector(".field-hint");
    var kind = fieldKind(select);
    var option = select.selectedOptions[0];

    if (hint) hint.textContent = (option && option.dataset.hint) || "";
    setOptions(operatorSelect, OPERATORS[kind] || OPERATORS.text);
    textInput.inputMode = kind === "number" ? "decimal" : "text";

    if (kind === "bool") {
        setOptions(boolSelect, [["true", "yes"], ["false", "no"]]);
        textInput.disabled = true;
        textInput.classList.add("d-none");
        boolSelect.disabled = false;
        boolSelect.classList.remove("d-none");
        return;
    }
    setOptions(boolSelect, [["true", "is empty"], ["false", "is not empty"]]);
    onOperatorChange(operatorSelect);
}

function onOperatorChange(select) {
    var row = select.closest(".condition-row");
    var textInput = row.querySelector(".value-text");
    var boolSelect = row.querySelector(".value-bool");
    var isEmpty = select.value === "is_empty";
    textInput.placeholder = /_any$/.test(select.value) ? LIST_PLACEHOLDER : "Value";
    textInput.disabled = isEmpty;
    textInput.classList.toggle("d-none", isEmpty);
    boolSelect.disabled = !isEmpty;
    boolSelect.classList.toggle("d-none", !isEmpty);
}

function onActionTypeChange(select) {
    var row = select.closest(".action-row");
    var destInput = row.querySelector(".action-dest");
    var isMove = select.value === "move";
    destInput.classList.toggle("d-none", !isMove);
    destInput.disabled = !isMove;
}

function updateEmptyNotice(containerId, noticeId) {
    var container = document.getElementById(containerId);
    var notice = document.getElementById(noticeId);
    if (!notice) return;
    notice.classList.toggle("d-none", container.children.length > 0);
}

function addFromTemplate(templateId, containerId, noticeId) {
    var clone = document.getElementById(templateId).content.cloneNode(true);
    var typeSelect = clone.querySelector("[name='action_type']");
    if (typeSelect) onActionTypeChange(typeSelect);
    document.getElementById(containerId).appendChild(clone);
    updateEmptyNotice(containerId, noticeId);
}

function testRule(button) {
    var form = document.getElementById("rule-form");
    var summary = document.querySelector("[data-test-summary]");
    var results = document.querySelector("[data-test-results]");
    var body = results.querySelector("tbody");
    summary.className = "small text-secondary";
    summary.textContent = "Testing...";
    button.disabled = true;
    fetch(button.dataset.url, {
        method: "POST",
        body: new FormData(form),
        credentials: "same-origin",
        headers: { "Accept": "application/json" }
    }).then(function(r) {
        return r.json().catch(function() { return { error: "Refused (HTTP " + r.status + ")." }; });
    }).then(function(data) {
        body.replaceChildren();
        if (data.error) {
            summary.className = "small text-danger";
            summary.textContent = data.error;
            results.hidden = true;
            return;
        }
        summary.className = "small";
        summary.textContent = data.matched + " of " + data.checked + " recent messages match.";
        data.matches.forEach(function(m) {
            var tr = document.createElement("tr");
            var score = document.createElement("td");
            score.textContent = m.score === null ? "-" : Number(m.score).toFixed(1);
            var who = document.createElement("td");
            var link = document.createElement("a");
            link.href = "/emails/" + encodeURIComponent(m.id);
            link.textContent = m.sender || "Unknown sender";
            var subject = document.createElement("div");
            subject.className = "small text-secondary";
            subject.textContent = m.subject || "(no subject)";
            who.appendChild(link);
            who.appendChild(subject);
            var at = document.createElement("td");
            at.className = "text-end small text-secondary text-nowrap";
            at.textContent = m.at;
            tr.appendChild(score);
            tr.appendChild(who);
            tr.appendChild(at);
            body.appendChild(tr);
        });
        results.hidden = data.matches.length === 0;
    }).catch(function() {
        summary.className = "small text-danger";
        summary.textContent = "Could not reach boxwatchr.";
    }).finally(function() {
        button.disabled = false;
    });
}

document.addEventListener("DOMContentLoaded", function() {
    var condContainer = document.getElementById("conditions-container");
    if (condContainer) {
        condContainer.addEventListener("change", function(e) {
            if (e.target.classList.contains("cond-field")) {
                onFieldChange(e.target);
            } else if (e.target.classList.contains("cond-operator")) {
                onOperatorChange(e.target);
            }
        });
        condContainer.addEventListener("click", function(e) {
            var btn = e.target.closest("[data-action='remove-condition']");
            if (!btn) return;
            btn.closest(".condition-row").remove();
            updateEmptyNotice("conditions-container", "conditions-empty");
        });
    }

    var actionsContainer = document.getElementById("actions-container");
    if (actionsContainer) {
        actionsContainer.addEventListener("change", function(e) {
            if (e.target.classList.contains("action-type")) onActionTypeChange(e.target);
        });
        actionsContainer.addEventListener("click", function(e) {
            var btn = e.target.closest("[data-action='remove-action']");
            if (!btn) return;
            btn.closest(".action-row").remove();
            updateEmptyNotice("actions-container", "actions-empty");
        });
    }

    document.addEventListener("click", function(e) {
        var btn = e.target.closest("[data-action]");
        if (!btn) return;
        if (btn.dataset.action === "add-condition") {
            addFromTemplate("condition-template", "conditions-container", "conditions-empty");
        } else if (btn.dataset.action === "add-action") {
            addFromTemplate("action-template", "actions-container", "actions-empty");
        } else if (btn.dataset.action === "test-rule") {
            testRule(btn);
        }
    });
});
