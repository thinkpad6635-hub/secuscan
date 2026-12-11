/* history.js - scan history with dashboard stats, comparison, filters, and rescan. */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var PER_PAGE = 10;
  var page = 1;
  var total = 0;
  var loading = false;
  var query = "";
  var statusFilter = "";
  var searchTimer = null;

  function escRescanUrl(url) {
    try { sessionStorage.setItem("secuscan_prefill_url", url); } catch (e) {}
    window.location.hash = "#/app/new";
  }

  async function removeScan(scan) {
    var ok = await ui.confirm(
      "Delete this scan?",
      "Scan #" + scan.scan_id + " and its findings will be removed permanently.",
      "Delete scan"
    );
    if (!ok) return;
    try {
      await SecuScan.api.scans.remove(scan.scan_id);
      ui.toast("Scan deleted.");
      if (page > 1 && total % PER_PAGE === 1) page -= 1;
      load();
      loadDashboard();
    } catch (err) {
      ui.toast(err.message, "error");
    }
  }

  function buildRow(scan) {
    var row = ui.element("tr", "is-clickable");

    var targetCell = ui.element("td", "cell-target");
    var link = ui.element("a", null, scan.target_url);
    link.href = "#/app/results/" + scan.scan_id;
    targetCell.appendChild(link);
    if (scan.scan_type === "heavy") {
      targetCell.appendChild(ui.element("span", "heavy-badge", "Heavy"));
    }
    row.appendChild(targetCell);

    var dateCell = ui.element("td", null, ui.formatDate(scan.started_at || scan.completed_at));
    if (scan.status && scan.status !== "completed") {
      dateCell.appendChild(document.createTextNode(" "));
      var pill = ui.element("span", "status-pill status-" + scan.status, ui.statusLabel(scan.status));
      dateCell.appendChild(pill);
    }
    row.appendChild(dateCell);

    var countCell = ui.element("td");
    var totalFindings = Number(scan.finding_total) || 0;
    var countPill = ui.element("span", "count-pill" + (totalFindings > 0 ? " has-issues" : ""), String(totalFindings));
    countPill.title = totalFindings === 1 ? "1 finding" : totalFindings + " findings";
    countCell.appendChild(countPill);
    row.appendChild(countCell);

    var severityCell = ui.element("td");
    if (scan.highest_severity) severityCell.appendChild(ui.severityBadge(scan.highest_severity));
    else severityCell.textContent = "\u2014";
    row.appendChild(severityCell);

    var actions = ui.element("td");
    var actionRow = ui.element("div", "row-actions");
    var view = ui.element("a", "btn btn-ghost btn-sm", "View");
    view.href = "#/app/results/" + scan.scan_id;
    actionRow.appendChild(view);

    var rescan = ui.element("button", "btn btn-ghost btn-sm", "Rescan");
    rescan.type = "button";
    rescan.addEventListener("click", function (event) {
      event.preventDefault();
      event.stopPropagation();
      escRescanUrl(scan.target_url);
    });
    actionRow.appendChild(rescan);

    var remove = ui.element("button", "btn btn-ghost btn-sm btn-delete", "Delete");
    remove.type = "button";
    remove.addEventListener("click", function (event) {
      event.preventDefault();
      event.stopPropagation();
      removeScan(scan);
    });
    actionRow.appendChild(remove);
    actions.appendChild(actionRow);
    row.appendChild(actions);

    row.addEventListener("click", function (event) {
      if (event.target.closest("a, button")) return;
      window.location.hash = "#/app/results/" + scan.scan_id;
    });
    return row;
  }

  function updatePagination() {
    var pages = Math.max(1, Math.ceil(total / PER_PAGE));
    var nav = ui.$("#history-pagination");
    nav.hidden = total <= PER_PAGE;
    ui.$("#history-page-label").textContent = "Page " + page + " of " + pages;
    ui.$("#history-prev").disabled = page <= 1;
    ui.$("#history-next").disabled = page >= pages;
  }

  function render(items, payloadTotal) {
    total = payloadTotal;
    var body = ui.$("#history-body");
    var table = ui.$("#history-table");
    var wrap = table.closest(".table-wrap");
    var empty = ui.$("#history-empty");
    ui.clearChildren(body);

    if (!items.length) {
      wrap.hidden = true;
      empty.hidden = false;
      updatePagination();
      return;
    }

    wrap.hidden = false;
    empty.hidden = true;
    items.forEach(function (scan) { body.appendChild(buildRow(scan)); });
    updatePagination();
  }

  function renderDashboard(data) {
    var stats = ui.$("#history-stats");
    var trend = ui.$("#history-trend");
    var comparison = ui.$("#history-comparison");
    if (!stats || !trend || !comparison) return;
    ui.clearChildren(stats);
    ui.clearChildren(trend);

    var cards = [
      { label: "Total scans", value: data.total_scans || 0, cls: "" },
      { label: "Completed", value: data.completed_scans || 0, cls: "" },
      { label: "Open findings", value: data.total_findings || 0, cls: "" },
      { label: "Critical + high", value: (data.findings_by_severity.critical || 0) + (data.findings_by_severity.high || 0), cls: " stat-critical" }
    ];
    cards.forEach(function (card) {
      var node = ui.element("div", "stat-card" + card.cls);
      node.appendChild(ui.element("div", "stat-label", card.label));
      node.appendChild(ui.element("div", "stat-value", String(card.value)));
      stats.appendChild(node);
    });

    if (data.comparison) {
      var c = data.comparison;
      var delta = c.latest_total - c.previous_total;
      var deltaText = delta === 0 ? "same total" : (delta > 0 ? "+" + delta + " more" : Math.abs(delta) + " fewer");
      comparison.textContent = "Latest scan vs previous: " + deltaText + " findings, " + c.new_issues + " new, " + c.resolved_issues + " no longer seen.";
    } else {
      comparison.textContent = "Complete two scans to see what changed between them.";
    }

    var points = data.trend || [];
    if (!points.length) {
      trend.appendChild(ui.element("p", "muted trend-empty", "No completed scans yet. Your finding trend will appear here."));
      return;
    }
    var max = Math.max.apply(null, points.map(function (p) { return p.total; }).concat([1]));
    points.forEach(function (point) {
      var col = ui.element("div", "trend-col");
      var bar = ui.element("div", "trend-bar");
      bar.style.height = Math.max(6, Math.round((point.total / max) * 100)) + "%";
      bar.title = "Scan #" + point.scan_id + ": " + point.total + " finding(s)";
      col.appendChild(bar);
      col.appendChild(ui.element("span", "trend-label", String(point.total)));
      trend.appendChild(col);
    });
  }

  async function loadDashboard() {
    try {
      var data = await SecuScan.api.scans.dashboard();
      renderDashboard(data);
    } catch (err) {
      /* dashboard is helpful, not blocking */
    }
  }

  async function load() {
    if (loading) return;
    loading = true;
    try {
      var data = await SecuScan.api.scans.list(page, PER_PAGE, query, statusFilter);
      if (data.items.length === 0 && page > 1) {
        page -= 1;
        loading = false;
        load();
        return;
      }
      render(data.items, data.total);
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      loading = false;
    }
  }

  function init() {
    ui.$("#history-prev").addEventListener("click", function () { if (page <= 1) return; page -= 1; load(); });
    ui.$("#history-next").addEventListener("click", function () { page += 1; load(); });
    var search = ui.$("#history-search");
    if (search) {
      search.addEventListener("input", function () {
        query = search.value.trim();
        if (searchTimer) window.clearTimeout(searchTimer);
        searchTimer = window.setTimeout(function () { page = 1; load(); }, 250);
      });
    }
    var status = ui.$("#history-status");
    if (status) {
      status.addEventListener("change", function () { statusFilter = status.value; page = 1; load(); });
    }
  }

  function open() {
    page = 1;
    query = "";
    statusFilter = "";
    var search = ui.$("#history-search");
    var status = ui.$("#history-status");
    if (search) search.value = "";
    if (status) status.value = "";
    ui.$("#history-table").closest(".table-wrap").hidden = true;
    ui.$("#history-empty").hidden = true;
    ui.$("#history-pagination").hidden = true;
    loadDashboard();
    load();
  }

  SecuScan.history = { init: init, open: open };
})();
