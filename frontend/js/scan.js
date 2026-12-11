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

  function selectedScanType() {
    var checked = ui.$('input[name="scan_type"]:checked');
    return checked ? checked.value : "normal";
  }

  function renderSubscription(subscription) {
    if (!subscription) return;
    var quota = ui.$("#subscription-quota");
    var tag = ui.$("#heavy-quota-tag");
    var banner = ui.$("#upgrade-banner");
    var crawlNote = ui.$("#scan-limits-crawl");
    var unlimited = subscription.unlimited_heavy;
    var remaining = subscription.heavy_scans_remaining;
    if (tag) {
      if (unlimited) {
        tag.textContent = subscription.is_pro ? "Unlimited on Pro" : "Unlimited for admins";
        tag.classList.remove("is-exhausted");
      } else if (remaining > 0) {
        tag.textContent = remaining + " of " + subscription.heavy_free_limit + " free heavy scans left";
        tag.classList.remove("is-exhausted");
      } else {
        tag.textContent = "Free heavy scans used up";
        tag.classList.add("is-exhausted");
      }
    }
    if (quota) {
      quota.textContent = unlimited
        ? "Pro plan: heavy scans are unlimited."
        : remaining > 0
          ? "Free plan: " + remaining + " heavy scan(s) left. Normal scans stay unlimited."
          : "Free plan: heavy quota used up. Normal scans stay unlimited â€” upgrade for more heavy scans.";
    }
    if (banner) {
      banner.hidden = unlimited || remaining > 0;
    }
    if (crawlNote) {
      crawlNote.textContent = selectedScanType() === "heavy"
        ? "Same-origin only, max 50 pages (heavy)"
        : "Same-origin only, max 15 pages";
    }
  }

  async function loadSubscription() {
    try {
      var data = await SecuScan.api.subscriptions.me();
      renderSubscription(data.subscription);
    } catch (err) {
      /* Quota line is helpful, not critical: the server still enforces it. */
    }
  }

  async function upgradeToPro(button) {
    ui.setBusy(button, true, "Upgrading\u2026");
    try {
      var data = await SecuScan.api.subscriptions.checkout();
      renderSubscription(data.subscription);
      if (SecuScan.session) {
        try {
          var me = await SecuScan.api.auth.me();
          SecuScan.session.setUser(me.user);
        } catch (err) { /* plan already applied server-side */ }
      }
      ui.toast("You are on Pro now. Heavy scans are unlimited.");
      var banner = ui.$("#upgrade-banner");
      if (banner) banner.hidden = true;
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      ui.setBusy(button, false);
    }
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
      var result = await SecuScan.api.scans.create(targetUrl, selectedScanType());
      if (result.subscription) renderSubscription(result.subscription);
      ui.setBusy(c.submit, true, "Scanning\u2026");
      beginLive(result.scan_id, targetUrl);
    } catch (err) {
      ui.setBusy(c.submit, false);
      if (err.status === 402) {
        showError(err.message);
        var banner = ui.$("#upgrade-banner");
        if (banner) banner.hidden = false;
        if (banner) banner.scrollIntoView({ behavior: "smooth", block: "nearest" });
        loadSubscription();
      } else {
        showError(err.message);
        ui.toast(err.message, "error");
      }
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

  function updateUrlState(raw) {
    var state = ui.$("#scan-url-state");
    var input = ui.$("#scan-url");
    if (!state || !input) return;
    var value = (raw || "").trim();
    if (!value) {
      state.textContent = "";
      state.classList.remove("is-valid");
      input.removeAttribute("aria-invalid");
      return;
    }
    if (/^https?:\/\/[^\s/]+\.[^\s/]+/i.test(value) || /^https?:\/\/localhost[:/]/i.test(value) || /^https?:\/\/127\.0\.0\.1[:/]/i.test(value)) {
      state.textContent = "Looks like a valid URL. Confirm authorization below to start.";
      state.classList.add("is-valid");
      input.removeAttribute("aria-invalid");
    } else {
      state.textContent = "Enter a full URL starting with http:// or https://";
      state.classList.remove("is-valid");
      input.setAttribute("aria-invalid", "true");
    }
  }

  function markActiveChip(value) {
    ui.$$("[data-fill]").forEach(function (chip) {
      chip.classList.toggle("is-active", chip.getAttribute("data-fill") === value);
    });
  }

  function syncScanTypeCards() {
    var type = selectedScanType();
    var normal = ui.$("#card-normal");
    var heavy = ui.$("#card-heavy");
    if (normal) normal.classList.toggle("is-selected", type === "normal");
    if (heavy) heavy.classList.toggle("is-selected", type === "heavy");
    var crawlNote = ui.$("#scan-limits-crawl");
    if (crawlNote) {
      crawlNote.textContent = type === "heavy"
        ? "Same-origin only, max 50 pages (heavy)"
        : "Same-origin only, max 15 pages";
    }
    var submit = ui.$("#scan-submit");
    if (submit && !submit.classList.contains("is-busy")) {
      submit.textContent = type === "heavy" ? "Start heavy scan" : "Start scan";
    }
  }

  function init() {
    var c = cache();
    c.form.addEventListener("submit", onSubmit);

    ui.$$('input[name="scan_type"]').forEach(function (radio) {
      radio.addEventListener("change", syncScanTypeCards);
    });
    syncScanTypeCards();

    var upgradeButton = ui.$("#upgrade-button");
    if (upgradeButton) {
      upgradeButton.addEventListener("click", function () {
        upgradeToPro(upgradeButton);
      });
    }
    loadSubscription();

    c.authorized.addEventListener("change", function () {
      c.submit.disabled = !c.authorized.checked;
    });

    c.input.addEventListener("input", function () {
      hideError();
      updateUrlState(c.input.value);
      markActiveChip(c.input.value.trim());
    });

    ui.$$("[data-fill]").forEach(function (chip) {
      chip.addEventListener("click", function () {
        c.input.value = chip.getAttribute("data-fill");
        hideError();
        updateUrlState(c.input.value);
        markActiveChip(c.input.value.trim());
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
    var prefill = '';
    try { prefill = sessionStorage.getItem('secuscan_prefill_url') || ''; } catch (e) { prefill = ''; }
    if (prefill && !ui.$('#scan-url').value.trim()) {
      ui.$('#scan-url').value = prefill;
      try { sessionStorage.removeItem('secuscan_prefill_url'); } catch (e) {}
    }
    syncScanTypeCards();
    loadSubscription();
    resetLive();
    ui.setBusy(ui.$('#scan-submit'), false);
    ui.$('#scan-submit').disabled = !ui.$('#scan-authorized').checked;
    updateUrlState(ui.$('#scan-url').value);
    markActiveChip(ui.$('#scan-url').value.trim());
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

