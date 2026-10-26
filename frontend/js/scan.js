/* scan.js - the "New scan" screen: submit a target, then poll live progress.
 *
 * The backend runs scans in a background thread and exposes progress through
 * GET /api/scans/<id>. We poll once a second (no websockets) and stop as soon
 * as the scan finishes, fails, or the user leaves the screen.
 */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var MODULES = [
    { key: "sqli", label: "SQL injection", start: 25, end: 50 },
    { key: "xss", label: "Reflected XSS", start: 50, end: 70 },
    { key: "headers", label: "Headers & cookies", start: 70, end: 85 },
    { key: "cve", label: "Outdated libraries", start: 85, end: 100 }
  ];

  var pollTimer = null;
  var completionTimer = null;
  var activeScanId = null;
  var lastLogLength = 0;
  var pollFailures = 0;
  var lastUrl = "";

  function cache() {
    return {
      form: ui.$("#scan-form"),
      input: ui.$("#scan-url"),
      authorized: ui.$("#scan-authorized"),
      submit: ui.$("#scan-submit"),
      error: ui.$("#scan-error"),
      live: ui.$("#live-scan"),
      liveUrl: ui.$("#live-url"),
      liveUrlText: ui.$("#live-url-text"),
      progress: ui.$("#live-progress"),
      bar: ui.$("#live-progress-bar"),
      percent: ui.$("#live-percent"),
      module: ui.$("#live-module"),
      modules: ui.$("#live-modules"),
      log: ui.$("#live-log"),
      failed: ui.$("#live-failed"),
      failedMessage: ui.$("#live-failed-message"),
      retry: ui.$("#live-retry")
    };
  }

  function showError(message) {
    var error = ui.$("#scan-error");
    error.textContent = message;
    error.hidden = false;
  }

  function hideError() {
    var error = ui.$("#scan-error");
    error.hidden = true;
    error.textContent = "";
  }

  function buildModuleChips() {
    var list = ui.$("#live-modules");
    ui.clearChildren(list);
    return MODULES.map(function (module) {
      var item = ui.element("li", "module-chip");
      var dot = ui.element("span", "state-dot");
      dot.setAttribute("aria-hidden", "true");
      item.appendChild(dot);
      item.appendChild(ui.element("span", null, module.label));
      list.appendChild(item);
      return { module: module, node: item };
    });
  }

  function resetLive() {
    var c = cache();
    c.live.hidden = true;
    c.failed.hidden = true;
    c.bar.style.width = "0%";
    c.percent.textContent = "0";
    c.module.textContent = "starting";
    c.progress.setAttribute("aria-valuenow", "0");
    c.liveUrlText.textContent = "\u2014";
    c.liveUrl.removeAttribute("title");
    c.log.textContent = "";
    c.live.classList.remove("is-complete", "is-failed");
  }

  function updateModules(percent) {
    var chips = ui.$$("#live-modules .module-chip");
    chips.forEach(function (chip, index) {
      var module = MODULES[index];
      if (!module) return;
      var done = percent >= module.end;
      var running = !done && percent >= module.start;
      chip.classList.toggle("is-done", done);
      chip.classList.toggle("is-running", running);
    });
  }

  function renderLog(lines) {
    var log = ui.$("#live-log");
    if (!log) return;

    if (lines.length < lastLogLength) {
      log.textContent = "";
      lastLogLength = 0;
    }

    for (var i = lastLogLength; i < lines.length; i += 1) {
      var line = lines[i] || {};
      var row = ui.element("div");
      var time = "";
      if (line.timestamp) {
        var date = new Date(line.timestamp);
        if (!isNaN(date.getTime())) {
          time = date.toLocaleTimeString(undefined, {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit"
          });
        }
      }
      if (time) {
        row.appendChild(ui.element("span", "time", "[" + time + "] "));
      }
      row.appendChild(document.createTextNode(line.message ? String(line.message) : ""));
      log.appendChild(row);
    }

    lastLogLength = lines.length;
    log.scrollTop = log.scrollHeight;
  }

  function updateProgress(data) {
    var c = cache();
    var percent = Math.max(0, Math.min(100, Number(data.progress) || 0));
    c.bar.style.width = percent + "%";
    c.percent.textContent = String(percent);
    c.progress.setAttribute("aria-valuenow", String(percent));
    c.module.textContent = ui.moduleLabel(data.current_module);
    updateModules(percent);
    renderLog(data.log || []);
  }

  function stopPolling() {
    if (pollTimer) {
      window.clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (completionTimer) {
      window.clearTimeout(completionTimer);
      completionTimer = null;
    }
  }

  function finishWithError(message) {
    var c = cache();
    stopPolling();
    c.live.classList.add("is-failed");
    c.failedMessage.textContent =
      message || "The scan failed. Check that the target is reachable and try again.";
    c.failed.hidden = false;
    ui.setBusy(c.submit, false);
  }

  async function poll() {
    pollTimer = null;
    if (!activeScanId) return;

    var scanId = activeScanId;
    var c = cache();

    try {
      var data = await SecuScan.api.scans.get(scanId);
      if (activeScanId !== scanId) return;

      pollFailures = 0;
      updateProgress(data);

      if (data.scan.status === "completed") {
        stopPolling();
        c.live.classList.add("is-complete");
        updateProgress({ progress: 100, current_module: "done", log: data.log || [] });
        ui.setBusy(c.submit, false);
        completionTimer = window.setTimeout(function () {
          completionTimer = null;
          if (window.location.hash.indexOf("#/app/new") === 0) {
            window.location.hash = "#/app/results/" + scanId;
          }
        }, 900);
        return;
      }

      if (data.scan.status === "failed") {
        var lines = data.log || [];
        var last = lines.length ? lines[lines.length - 1].message : "";
        finishWithError(
          last && /failed/i.test(last)
            ? last
            : "The scan failed. Check that the target is reachable and try again."
        );
        return;
      }

      pollTimer = window.setTimeout(poll, 1000);
    } catch (err) {
      if (activeScanId !== scanId) return;
      if (err.status === 404) {
        finishWithError("This scan no longer exists. It may have been deleted.");
        return;
      }
      pollFailures += 1;
      if (pollFailures >= 5) {
        finishWithError(
          "Lost contact with the server while the scan was running. Check your connection and the scan history."
        );
        return;
      }
      pollTimer = window.setTimeout(poll, 1600);
    }
  }

  function beginLive(scanId, targetUrl) {
    var c = cache();
    activeScanId = scanId;
    lastLogLength = 0;
    pollFailures = 0;
    c.live.hidden = false;
    c.failed.hidden = true;
    c.live.classList.remove("is-complete", "is-failed");
    c.liveUrlText.textContent = targetUrl;
    c.liveUrl.title = targetUrl;
    c.bar.style.width = "0%";
    c.percent.textContent = "0";
    c.module.textContent = "starting";
    c.progress.setAttribute("aria-valuenow", "0");
    c.log.textContent = "";
    buildModuleChips();
    updateModules(0);
    c.live.scrollIntoView({ behavior: "smooth", block: "nearest" });
    poll();
  }

  async function startScan(targetUrl) {
    var c = cache();
    hideError();
    stopPolling();

    lastUrl = targetUrl;
    c.live.hidden = true;
    c.failed.hidden = true;
    ui.setBusy(c.submit, true, "Starting\u2026");

    try {
      var result = await SecuScan.api.scans.create(targetUrl);
      ui.setBusy(c.submit, true, "Scanning\u2026");
      beginLive(result.scan_id, targetUrl);
    } catch (err) {
      ui.setBusy(c.submit, false);
      showError(err.message);
      ui.toast(err.message, "error");
    }
  }

  function onSubmit(event) {
    event.preventDefault();
    var c = cache();
    var raw = c.input.value.trim();

    if (!raw) {
      showError("Enter the URL you want to scan.");
      c.input.focus();
      return;
    }
    if (!/^https?:\/\//i.test(raw)) {
      showError("Enter a full URL starting with http:// or https://.");
      c.input.focus();
      return;
    }
    if (!c.authorized.checked) {
      showError("Confirm you are authorized to test this target.");
      return;
    }
    startScan(raw);
  }

  function init() {
    var c = cache();
    c.form.addEventListener("submit", onSubmit);

    c.authorized.addEventListener("change", function () {
      c.submit.disabled = !c.authorized.checked;
    });

    c.input.addEventListener("input", hideError);

    ui.$$("[data-fill]").forEach(function (chip) {
      chip.addEventListener("click", function () {
        c.input.value = chip.getAttribute("data-fill");
        hideError();
        c.input.focus();
      });
    });

    c.retry.addEventListener("click", function () {
      if (!lastUrl) return;
      if (!c.authorized.checked) {
        showError("Confirm you are authorized to test this target.");
        return;
      }
      startScan(lastUrl);
    });
  }

  function open() {
    stopPolling();
    activeScanId = null;
    lastLogLength = 0;
    hideError();
    resetLive();
    ui.setBusy(ui.$("#scan-submit"), false);
    ui.$("#scan-submit").disabled = !ui.$("#scan-authorized").checked;
  }

  function leave() {
    stopPolling();
    if (!activeScanId) return;
    activeScanId = null;
  }

  SecuScan.scan = {
    init: init,
    open: open,
    leave: leave
  };
})();
