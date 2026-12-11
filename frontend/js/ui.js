/* ui.js - small shared helpers: DOM lookup, toasts, confirm dialog, formatting.
 * Nothing here talks to the network. Keeping it separate means every view uses
 * the same wording and the same date/severity formatting.
 */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});

  function $(selector, root) {
    return (root || document).querySelector(selector);
  }

  function $$(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  function element(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function toast(message, type) {
    var region = $("#toast-region");
    if (!region) return;
    var item = element("div", "toast" + (type === "error" ? " toast-error" : ""), message);
    region.appendChild(item);
    window.setTimeout(function () {
      if (item.parentNode) item.parentNode.removeChild(item);
    }, 5200);
  }

  function confirmAction(title, message, confirmLabel) {
    var dialog = $("#confirm-dialog");
    if (!dialog) return Promise.resolve(window.confirm(message));

    $("#confirm-title").textContent = title || "Are you sure?";
    $("#confirm-message").textContent = message || "This action cannot be undone.";
    var okButton = $("#confirm-ok");
    okButton.textContent = confirmLabel || "Confirm";

    if (typeof dialog.showModal !== "function") {
      return Promise.resolve(window.confirm(message));
    }

    if (dialog.open) dialog.close("cancel");

    return new Promise(function (resolve) {
      function onClose() {
        dialog.removeEventListener("close", onClose);
        resolve(dialog.returnValue === "confirm");
      }
      dialog.addEventListener("close", onClose);
      dialog.returnValue = "cancel";
      dialog.showModal();
    });
  }

  function formatDate(iso) {
    if (!iso) return "\u2014";
    var date = new Date(iso);
    if (isNaN(date.getTime())) return "\u2014";
    return date.toLocaleString(undefined, {
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    });
  }

  function severityClass(severity) {
    return "sev-" + String(severity || "").toLowerCase();
  }

  function severityLabel(severity) {
    if (!severity) return "None";
    var text = String(severity);
    return text.charAt(0).toUpperCase() + text.slice(1).toLowerCase();
  }

  function severityBadge(severity) {
    var value = severity || "none";
    return element("span", "sev-badge " + severityClass(value), severityLabel(value));
  }

  function statusLabel(status) {
    var labels = {
      queued: "Queued",
      running: "Running",
      completed: "Completed",
      failed: "Failed"
    };
    return labels[status] || (status ? status : "Unknown");
  }

  function setBusy(button, busy, busyLabel) {
    if (!button) return;
    if (busy) {
      if (!button.dataset.label) button.dataset.label = button.textContent;
      button.textContent = busyLabel || "Working\u2026";
      button.disabled = true;
      button.classList.add("is-busy");
    } else {
      if (button.dataset.label) {
        button.textContent = button.dataset.label;
        delete button.dataset.label;
      }
      button.disabled = false;
      button.classList.remove("is-busy");
    }
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function moduleLabel(key) {
    var labels = {
      crawl: "Crawling",
      sqli: "SQL injection",
      xss: "Reflected XSS",
      headers: "Headers & cookies",
      cve: "Outdated libraries",
      done: "Finished",
      failed: "Failed",
      queued: "Queued",
      running: "Running"
    };
    return labels[key] || (key ? String(key) : "");
  }

  function downloadScanReport(scanId) {
    var link = document.createElement("a");
    link.href = SecuScan.api.scans.reportUrl(scanId);
    link.setAttribute("download", "secuscan-report-" + scanId + ".pdf");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  }

  function downloadUserReport(userId) {
    var link = document.createElement("a");
    link.href = SecuScan.api.admin.reportUrl(userId);
    link.setAttribute("download", "secuscan-user-report-" + userId + ".pdf");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  }

  SecuScan.ui = {
    $: $,
    $$: $$,
    element: element,
    toast: toast,
    confirm: confirmAction,
    formatDate: formatDate,
    severityClass: severityClass,
    severityLabel: severityLabel,
    severityBadge: severityBadge,
    statusLabel: statusLabel,
    setBusy: setBusy,
    clearChildren: clearChildren,
    moduleLabel: moduleLabel,
    downloadScanReport: downloadScanReport,
    downloadUserReport: downloadUserReport
  };
})();
