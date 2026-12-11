/* results.js - scan detail screen with severity summary and fix advice.
 *
 * A result can be opened while the scan is still running (for example from the
 * history page), so this view polls until the scan reaches a final state.
 */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var SEVERITIES = ["critical", "high", "medium", "low"];
  var pollTimer = null;
  var currentId = null;
  var currentScan = null;
  var currentFindings = [];
  var activeFilter = "all";

  var VERDICTS = {
    critical: {
      cls: "is-critical",
      title: "Critical issues need attention first",
      text: "Fix the critical findings below before this target goes any further. Download the PDF report to share them with your team."
    },
    high: {
      cls: "is-high",
      title: "High-risk issues found",
      text: "No critical issues, but high-severity findings should be fixed soon. Each finding below includes a plain-English fix."
    },
    medium: {
      cls: "is-medium",
      title: "Mostly medium and low issues",
      text: "Nothing critical or high was found. Work through the medium findings first, then the low ones."
    },
    low: {
      cls: "is-low",
      title: "Only low-severity issues found",
      text: "These are worth tidying up, but they are not urgent. Review each fix example below."
    },
    clean: {
      cls: "is-clean",
      title: "No issues found by these checks",
      text: "That is good news, but it is not a guarantee of security. SecuScan only runs four non-destructive checks."
    }
  };

  function stopPolling() {
    if (pollTimer) {
      window.clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function countsFrom(findings) {
    var counts = { critical: 0, high: 0, medium: 0, low: 0 };
    findings.forEach(function (finding) {
      if (counts[finding.severity] !== undefined) counts[finding.severity] += 1;
    });
    return counts;
  }

  function renderSummary(findings) {
    var container = ui.$("#results-summary");
    ui.clearChildren(container);
    var counts = countsFrom(findings);

    SEVERITIES.forEach(function (severity) {
      var card = ui.element("div", "stat-card stat-" + severity);
      card.appendChild(ui.element("div", "stat-label", ui.severityLabel(severity)));
      card.appendChild(ui.element("div", "stat-value", String(counts[severity])));
      container.appendChild(card);
    });
  }

  function chevronIcon() {
    var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    var path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", "M9 6l6 6-6 6");
    svg.appendChild(path);
    return svg;
  }

  function renderVerdictAndDistribution(findings) {
    var verdict = ui.$("#results-verdict");
    var distribution = ui.$("#results-distribution");
    var counts = countsFrom(findings);
    var total = findings.length;

    if (verdict) {
      ui.clearChildren(verdict);
      if (!total) {
        verdict.className = "verdict " + VERDICTS.clean.cls;
        verdict.appendChild(ui.element("h3", null, VERDICTS.clean.title));
        verdict.appendChild(ui.element("p", null, VERDICTS.clean.text));
      } else {
        var top = SEVERITIES.filter(function (s) { return counts[s] > 0; })[0];
        var v = VERDICTS[top];
        verdict.className = "verdict " + v.cls;
        verdict.appendChild(ui.element("h3", null, v.title));
        verdict.appendChild(ui.element("p", null, v.text));
      }
      verdict.hidden = false;
    }

    if (distribution) {
      ui.clearChildren(distribution);
      if (total) {
        SEVERITIES.forEach(function (severity) {
          if (!counts[severity]) return;
          var segment = ui.element("span", "d-" + severity);
          segment.style.width = (counts[severity] / total) * 100 + "%";
          segment.title = ui.severityLabel(severity) + ": " + counts[severity];
          distribution.appendChild(segment);
        });
        distribution.hidden = false;
      } else {
        distribution.hidden = true;
      }
    }
  }

  function renderFilters(findings) {
    var toolbar = ui.$("#results-toolbar");
    var wrap = ui.$("#results-filters");
    if (!toolbar || !wrap) return;
    ui.clearChildren(wrap);
    if (!findings.length) {
      toolbar.hidden = true;
      return;
    }
    toolbar.hidden = false;
    var counts = countsFrom(findings);
    var options = [{ key: "all", label: "All", count: findings.length }].concat(
      SEVERITIES.filter(function (s) { return counts[s] > 0; }).map(function (s) {
        return { key: s, label: ui.severityLabel(s), count: counts[s] };
      })
    );
    options.forEach(function (option) {
      var chip = ui.element("button", "filter-chip" + (activeFilter === option.key ? " is-active" : ""));
      chip.type = "button";
      chip.setAttribute("aria-pressed", activeFilter === option.key ? "true" : "false");
      chip.appendChild(document.createTextNode(option.label + " "));
      chip.appendChild(ui.element("span", "count", String(option.count)));
      chip.addEventListener("click", function () {
        activeFilter = option.key;
        renderFindings(currentFindings);
      });
      wrap.appendChild(chip);
    });
    var expand = ui.$("#results-expand-all");
    if (expand) {
      expand.textContent = "Expand all";
      expand.onclick = function () { setAllExpanded(true); };
    }
  }

  function setAllExpanded(expanded) {
    ui.$$("#results-findings .finding").forEach(function (article) {
      var header = article.querySelector(".finding-header");
      var body = article.querySelector(".finding-body");
      if (!header || !body || body.hidden === !expanded) return;
      header.setAttribute("aria-expanded", expanded ? "true" : "false");
      body.hidden = !expanded;
    });
    var expand = ui.$("#results-expand-all");
    if (expand) expand.textContent = expanded ? "Collapse all" : "Expand all";
    if (expand) {
      expand.onclick = function () { setAllExpanded(!expanded); };
    }
  }

  function buildFinding(finding) {
    var article = ui.element("article", "finding sev-" + finding.severity);
    var bodyId = "finding-body-" + finding.finding_id;

    var header = ui.element("button", "finding-header");
    header.type = "button";
    header.setAttribute("aria-expanded", "false");
    header.setAttribute("aria-controls", bodyId);

    header.appendChild(ui.severityBadge(finding.severity));
    header.appendChild(ui.element("span", "finding-title", finding.vuln_type));
    header.appendChild(ui.element("span", "finding-location", finding.location));
    var caret = ui.element("span", "finding-caret");
    caret.appendChild(chevronIcon());
    header.appendChild(caret);

    var body = ui.element("div", "finding-body");
    body.id = bodyId;
    body.hidden = true;

    var descriptionTitle = ui.element("h4", null, "What this means");
    body.appendChild(descriptionTitle);
    body.appendChild(ui.element("p", null, finding.description));

    var remediation = finding.remediation || {};
    if (remediation.fix_summary) {
      body.appendChild(ui.element("h4", null, "How to fix"));
      body.appendChild(ui.element("p", null, remediation.fix_summary));
    }

    if (remediation.code_example) {
      body.appendChild(ui.element("h4", null, "Example"));
      body.appendChild(ui.element("pre", "code-block", remediation.code_example));

      var codeRow = ui.element("div", "code-row");
      var copyButton = ui.element("button", "btn btn-ghost btn-sm", "Copy example");
      copyButton.type = "button";
      copyButton.addEventListener("click", function () {
        copyText(remediation.code_example, copyButton);
      });
      codeRow.appendChild(copyButton);
      body.appendChild(codeRow);
    }

    if (remediation.reference_link) {
      var link = ui.element("a", "ref-link", "Read the official guidance");
      link.href = remediation.reference_link;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      body.appendChild(link);
    }

    header.addEventListener("click", function () {
      var expanded = header.getAttribute("aria-expanded") === "true";
      header.setAttribute("aria-expanded", expanded ? "false" : "true");
      body.hidden = expanded;
    });

    article.appendChild(header);
    article.appendChild(body);
    return article;
  }

  function copyText(text, button) {
    function done() {
      var label = button.textContent;
      button.textContent = "Copied";
      window.setTimeout(function () {
        button.textContent = label;
      }, 1600);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {
        ui.toast("Could not copy automatically. Select the example and copy it.", "error");
      });
    } else {
      ui.toast("Copy is not available in this browser. Select the example and copy it.", "error");
    }
  }

  function renderFindings(findings) {
    currentFindings = findings;
    var container = ui.$("#results-findings");
    var empty = ui.$("#results-empty");
    ui.clearChildren(container);

    if (!findings.length) {
      empty.hidden = false;
      return;
    }

    var visible = activeFilter === "all"
      ? findings
      : findings.filter(function (f) { return f.severity === activeFilter; });

    empty.hidden = visible.length > 0;
    if (!visible.length) {
      empty.textContent = "";
      empty.appendChild(ui.element("p", null, "No " + ui.severityLabel(activeFilter).toLowerCase() + " findings in this scan."));
      var reset = ui.element("button", "btn btn-ghost btn-sm", "Show all findings");
      reset.type = "button";
      reset.addEventListener("click", function () {
        activeFilter = "all";
        renderFindings(currentFindings);
      });
      empty.appendChild(reset);
      return;
    }
    visible.forEach(function (finding) {
      container.appendChild(buildFinding(finding));
    });
    renderFilters(findings);
  }

  function renderScan(data) {
    var scan = data.scan;
    var findings = data.findings || [];
    currentScan = scan;

    ui.$("#results-target").textContent = scan.target_url;
    ui.$("#results-target").title = scan.target_url;

    var when = scan.completed_at || scan.started_at;
    var meta =
      "Scan #" + scan.scan_id + " \u00b7 " +
      (scan.scan_type === "heavy" ? "Heavy scan" : "Normal scan") +
      " \u00b7 " + ui.statusLabel(scan.status);
    if (when) meta += " \u00b7 " + ui.formatDate(when);
    meta += " \u00b7 " + findings.length + (findings.length === 1 ? " finding" : " findings");
    ui.$("#results-meta").textContent = meta;

    renderSummary(findings);
    renderVerdictAndDistribution(findings);
    renderFindings(findings);

    var download = ui.$("#download-pdf");
    download.disabled = scan.status !== "completed";
    download.title =
      scan.status === "completed"
        ? "Download the PDF report"
        : "The report is available after the scan completes";
  }

  function renderPending(data) {
    var scan = data.scan;
    currentScan = scan;
    ui.$("#results-target").textContent = scan.target_url;
    ui.$("#results-target").title = scan.target_url;
    ui.$("#results-meta").textContent =
      "Scan #" + scan.scan_id + " \u00b7 " + ui.statusLabel(scan.status) +
      " \u00b7 " + (Number(data.progress) || 0) + "% complete";
    ui.clearChildren(ui.$("#results-summary"));
    ui.clearChildren(ui.$("#results-findings"));
    var verdict = ui.$("#results-verdict");
    if (verdict) verdict.hidden = true;
    var distribution = ui.$("#results-distribution");
    if (distribution) distribution.hidden = true;
    var toolbar = ui.$("#results-toolbar");
    if (toolbar) toolbar.hidden = true;
    ui.$("#results-empty").hidden = true;
    ui.$("#download-pdf").disabled = true;
  }

  function renderFailed() {
    ui.$("#results-meta").textContent = "This scan failed before it produced any findings.";
    ui.clearChildren(ui.$("#results-summary"));
    ui.clearChildren(ui.$("#results-findings"));
    var verdict = ui.$("#results-verdict");
    if (verdict) verdict.hidden = true;
    var distribution = ui.$("#results-distribution");
    if (distribution) distribution.hidden = true;
    var toolbar = ui.$("#results-toolbar");
    if (toolbar) toolbar.hidden = true;
    ui.$("#results-empty").hidden = true;
    ui.$("#download-pdf").disabled = true;
  }

  async function load(scanId) {
    stopPolling();
    var data;
    try {
      data = await SecuScan.api.scans.get(scanId);
    } catch (err) {
      if (currentId === scanId) {
        ui.toast(err.message, "error");
        if (err.status === 404 || err.status === 403) {
          window.location.hash = "#/app/history";
        }
      }
      return;
    }

    if (currentId !== scanId) return;

    if (data.scan.status === "completed") {
      renderScan(data);
      return;
    }
    if (data.scan.status === "failed") {
      renderFailed();
      return;
    }

    renderPending(data);
    pollTimer = window.setTimeout(function () {
      pollTimer = null;
      if (currentId === scanId) load(scanId);
    }, 1500);
  }

  function open(scanId) {
    var id = parseInt(scanId, 10);
    if (!id || id < 1) {
      ui.toast("That scan link is not valid.", "error");
      window.location.hash = "#/app/history";
      return;
    }
    currentId = id;
    currentScan = null;
    currentFindings = [];
    activeFilter = "all";
    ui.$("#results-target").textContent = "Loading\u2026";
    ui.$("#results-meta").textContent = "";
    ui.clearChildren(ui.$("#results-summary"));
    ui.clearChildren(ui.$("#results-findings"));
    var verdict = ui.$("#results-verdict");
    if (verdict) verdict.hidden = true;
    var distribution = ui.$("#results-distribution");
    if (distribution) distribution.hidden = true;
    var toolbar = ui.$("#results-toolbar");
    if (toolbar) toolbar.hidden = true;
    ui.$("#results-empty").hidden = true;
    ui.$("#download-pdf").disabled = true;
    load(id);
  }

  function leave() {
    stopPolling();
    currentId = null;
  }

  function init() {
    ui.$("#download-pdf").addEventListener("click", function () {
      if (!currentScan || currentScan.status !== "completed") {
        ui.toast("The report is available after the scan completes.", "error");
        return;
      }
      ui.downloadScanReport(currentScan.scan_id);
    });
  }

  SecuScan.results = {
    init: init,
    open: open,
    leave: leave
  };
})();
