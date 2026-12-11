/* admin.js - admin stats, scans/users management, audit log, and user details. */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var PER_PAGE = 20;
  var scansPage = 1, scansTotal = 0, usersPage = 1, usersTotal = 0, auditPage = 1, auditTotal = 0;
  var loadingScans = false, loadingUsers = false, loadingAudit = false;
  var activeTab = "scans";
  var scanQuery = "", scanStatus = "", userQuery = "";
  var selectedUsers = {};
  var searchTimer = null;

  function currentUserId() { var u = SecuScan.session && SecuScan.session.getUser(); return u ? u.user_id : null; }

  function showTab(name) {
    activeTab = ["users", "audit"].indexOf(name) !== -1 ? name : "scans";
    ui.$$("[data-admin-tab]").forEach(function (tab) {
      var active = tab.getAttribute("data-admin-tab") === activeTab;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });
    ui.$("#admin-scans").hidden = activeTab !== "scans";
    ui.$("#admin-users").hidden = activeTab !== "users";
    var audit = ui.$("#admin-audit"); if (audit) audit.hidden = activeTab !== "audit";
    if (activeTab === "audit") loadAudit();
  }

  function renderStats(stats) {
    var container = ui.$("#admin-stats"); ui.clearChildren(container);
    var critical = (stats.findings_by_severity && stats.findings_by_severity.critical) || 0;
    var failed = (stats.scans_by_status && stats.scans_by_status.failed) || 0;
    var cards = [
      { label: "Total users", value: stats.total_users || 0, cls: "" },
      { label: "Total scans", value: stats.total_scans || 0, cls: "" },
      { label: "Active scans", value: stats.active_scans || 0, cls: "" },
      { label: "Failed scans", value: failed, cls: failed ? " stat-high" : "" },
      { label: "Critical findings", value: critical, cls: " stat-critical" },
      { label: "Avg scan time", value: (stats.avg_scan_seconds || 0) + "s", cls: "" }
    ];
    cards.forEach(function (card) {
      var node = ui.element("div", "stat-card" + card.cls);
      node.appendChild(ui.element("div", "stat-label", card.label));
      node.appendChild(ui.element("div", "stat-value", String(card.value)));
      container.appendChild(node);
    });
  }
  async function loadStats() { try { renderStats(await SecuScan.api.admin.stats()); } catch (err) { ui.toast(err.message, "error"); } }

  function updatePagination(prefix, page, total) {
    var pages = Math.max(1, Math.ceil(total / PER_PAGE));
    var nav = ui.$("#" + prefix + "-page").closest(".pagination");
    nav.hidden = total <= PER_PAGE;
    ui.$("#" + prefix + "-page").textContent = "Page " + page + " of " + pages;
    ui.$("#" + prefix + "-prev").disabled = page <= 1;
    ui.$("#" + prefix + "-next").disabled = page >= pages;
  }
  function emptyRow(body, columns, message) { var row = ui.element("tr"); var cell = ui.element("td", "muted", message); cell.colSpan = columns; row.appendChild(cell); body.appendChild(row); }

  function buildScanRow(scan) {
    var row = ui.element("tr", "is-clickable");
    var target = ui.element("td", "cell-target");
    var link = ui.element("a", null, scan.target_url); link.href = "#/app/results/" + scan.scan_id; target.appendChild(link); row.appendChild(target);
    row.appendChild(ui.element("td", null, scan.username || "\u2014"));
    var statusCell = ui.element("td"); statusCell.appendChild(ui.element("span", "status-pill status-" + scan.status, ui.statusLabel(scan.status))); row.appendChild(statusCell);
    row.appendChild(ui.element("td", "mono", String(scan.finding_count || 0)));
    row.appendChild(ui.element("td", null, ui.formatDate(scan.started_at || scan.completed_at)));
    row.addEventListener("click", function (event) { if (event.target.closest("a, button")) return; window.location.hash = "#/app/results/" + scan.scan_id; });
    return row;
  }

  async function changeUser(user, payload, button, label) {
    var ok = await ui.confirm(label.title, label.message, label.confirm); if (!ok) return;
    ui.setBusy(button, true, "Saving\u2026");
    try { await SecuScan.api.admin.updateUser(user.user_id, payload); ui.toast(label.done); loadUsers(); loadStats(); }
    catch (err) { ui.toast(err.message, "error"); } finally { ui.setBusy(button, false); }
  }

  function buildUserRow(user) {
    var isSelf = user.user_id === currentUserId();
    var row = ui.element("tr");
    var selectCell = ui.element("td");
    var box = document.createElement("input"); box.type = "checkbox"; box.checked = !!selectedUsers[user.user_id]; box.disabled = isSelf;
    box.setAttribute("aria-label", "Select " + user.username);
    box.addEventListener("change", function () { if (box.checked) selectedUsers[user.user_id] = true; else delete selectedUsers[user.user_id]; });
    selectCell.appendChild(box); row.appendChild(selectCell);
    row.appendChild(ui.element("td", null, user.username));
    row.appendChild(ui.element("td", "cell-target", user.email));
    row.appendChild(ui.element("td", "mono", user.role));
    row.appendChild(ui.element("td", "mono", String(user.scan_count || 0)));
    var statusCell = ui.element("td"); statusCell.appendChild(ui.element("span", "status-pill " + (user.is_active ? "status-completed" : "status-failed"), user.is_active ? "Active" : "Disabled")); row.appendChild(statusCell);
    var actions = ui.element("td", "admin-user-actions");
    var detailsLink = ui.element("a", "btn btn-primary btn-sm", "View details"); detailsLink.href = "#/app/user-details/" + user.user_id; actions.appendChild(detailsLink);
    var roleButton = ui.element("button", "btn btn-ghost btn-sm", user.role === "admin" ? "Make user" : "Make admin"); roleButton.type = "button"; roleButton.disabled = isSelf;
    if (!isSelf) roleButton.addEventListener("click", function () { var nextRole = user.role === "admin" ? "user" : "admin"; changeUser(user, { role: nextRole }, roleButton, { title: nextRole === "admin" ? "Grant admin access?" : "Remove admin access?", message: user.username + " will " + (nextRole === "admin" ? "be able to manage the platform." : "become a normal user."), confirm: nextRole === "admin" ? "Make admin" : "Make user", done: user.username + " updated." }); });
    actions.appendChild(roleButton);
    var activeButton = ui.element("button", "btn btn-ghost btn-sm", user.is_active ? "Deactivate" : "Activate"); activeButton.type = "button"; activeButton.disabled = isSelf;
    if (!isSelf) activeButton.addEventListener("click", function () { var activate = !user.is_active; changeUser(user, { is_active: activate }, activeButton, { title: activate ? "Activate this account?" : "Deactivate this account?", message: activate ? user.username + " will be able to log in again." : user.username + " will be blocked from logging in.", confirm: activate ? "Activate" : "Deactivate", done: user.username + " updated." }); });
    actions.appendChild(activeButton);
    var reportButton = ui.element("button", "btn btn-ghost btn-sm", "Download PDF"); reportButton.type = "button"; reportButton.addEventListener("click", function () { ui.downloadUserReport(user.user_id); }); actions.appendChild(reportButton);
    row.appendChild(actions); return row;
  }

  async function loadScans() {
    if (loadingScans) return; loadingScans = true;
    try {
      var data = await SecuScan.api.admin.scans(scansPage, PER_PAGE, scanQuery, scanStatus);
      scansTotal = data.total; var body = ui.$("#admin-scans-body"); ui.clearChildren(body);
      if (!data.items.length) emptyRow(body, 5, "No scans found."); else data.items.forEach(function (scan) { body.appendChild(buildScanRow(scan)); });
      updatePagination("admin-scans", scansPage, scansTotal);
    } catch (err) { ui.toast(err.message, "error"); } finally { loadingScans = false; }
  }

  async function loadUsers() {
    if (loadingUsers) return; loadingUsers = true;
    try {
      var data = await SecuScan.api.admin.users(usersPage, PER_PAGE, userQuery);
      usersTotal = data.total; var body = ui.$("#admin-users-body"); ui.clearChildren(body);
      if (!data.items.length) emptyRow(body, 7, "No users found."); else data.items.forEach(function (user) { body.appendChild(buildUserRow(user)); });
      updatePagination("admin-users", usersPage, usersTotal);
    } catch (err) { ui.toast(err.message, "error"); } finally { loadingUsers = false; }
  }

  async function loadAudit() {
    if (loadingAudit) return; loadingAudit = true;
    try {
      var data = await SecuScan.api.admin.auditLogs(auditPage, PER_PAGE);
      auditTotal = data.total; var body = ui.$("#admin-audit-body"); ui.clearChildren(body);
      if (!data.items.length) emptyRow(body, 4, "No admin activity yet."); else data.items.forEach(function (log) {
        var row = ui.element("tr");
        row.appendChild(ui.element("td", null, ui.formatDate(log.created_at)));
        row.appendChild(ui.element("td", null, log.actor_username || "system"));
        row.appendChild(ui.element("td", "mono", log.action || ""));
        row.appendChild(ui.element("td", null, log.details || "\u2014"));
        body.appendChild(row);
      });
      updatePagination("admin-audit", auditPage, auditTotal);
    } catch (err) { ui.toast(err.message, "error"); } finally { loadingAudit = false; }
  }

  async function bulkAction(action) {
    var ids = Object.keys(selectedUsers).map(function (id) { return parseInt(id, 10); }).filter(function (n) { return n > 0; });
    if (!ids.length) { ui.toast("Select at least one user first.", "error"); return; }
    var label = action === "activate" ? "Activate" : "Deactivate";
    var ok = await ui.confirm(label + " selected users?", label + " " + ids.length + " selected user(s). Your own account is never changed by bulk actions.", label);
    if (!ok) return;
    try {
      var result = await SecuScan.api.admin.bulkUsers(ids, action);
      selectedUsers = {}; ui.toast(result.updated + " user(s) updated."); loadUsers(); loadStats();
    } catch (err) { ui.toast(err.message, "error"); }
  }

  function init() {
    initUserDetails();
    ui.$$("[data-admin-tab]").forEach(function (tab) { tab.addEventListener("click", function () { showTab(tab.getAttribute("data-admin-tab")); }); });
    ui.$("#admin-scans-prev").addEventListener("click", function () { if (scansPage <= 1) return; scansPage -= 1; loadScans(); });
    ui.$("#admin-scans-next").addEventListener("click", function () { scansPage += 1; loadScans(); });
    ui.$("#admin-users-prev").addEventListener("click", function () { if (usersPage <= 1) return; usersPage -= 1; loadUsers(); });
    ui.$("#admin-users-next").addEventListener("click", function () { usersPage += 1; loadUsers(); });
    var auditPrev = ui.$("#admin-audit-prev"); if (auditPrev) auditPrev.addEventListener("click", function () { if (auditPage <= 1) return; auditPage -= 1; loadAudit(); });
    var auditNext = ui.$("#admin-audit-next"); if (auditNext) auditNext.addEventListener("click", function () { auditPage += 1; loadAudit(); });

    var scanSearch = ui.$("#admin-scan-search");
    if (scanSearch) scanSearch.addEventListener("input", function () { scanQuery = scanSearch.value.trim(); window.clearTimeout(searchTimer); searchTimer = window.setTimeout(function () { scansPage = 1; loadScans(); }, 250); });
    var scanStatusEl = ui.$("#admin-scan-status");
    if (scanStatusEl) scanStatusEl.addEventListener("change", function () { scanStatus = scanStatusEl.value; scansPage = 1; loadScans(); });
    var userSearch = ui.$("#admin-user-search");
    if (userSearch) userSearch.addEventListener("input", function () { userQuery = userSearch.value.trim(); window.clearTimeout(searchTimer); searchTimer = window.setTimeout(function () { usersPage = 1; loadUsers(); }, 250); });
    var act = ui.$("#admin-users-activate"); if (act) act.addEventListener("click", function () { bulkAction("activate"); });
    var deact = ui.$("#admin-users-deactivate"); if (deact) deact.addEventListener("click", function () { bulkAction("deactivate"); });
  }

  function open() {
    var user = SecuScan.session && SecuScan.session.getUser();
    if (!user || user.role !== "admin") { ui.toast("The admin panel is for administrators only.", "error"); window.location.hash = "#/app/new"; return; }
    scansPage = 1; usersPage = 1; auditPage = 1; selectedUsers = {};
    var ss = ui.$("#admin-scan-search"); if (ss) ss.value = ""; scanQuery = ""; scanStatus = ""; var st = ui.$("#admin-scan-status"); if (st) st.value = "";
    var us = ui.$("#admin-user-search"); if (us) us.value = ""; userQuery = "";
    showTab(activeTab); loadStats(); loadScans(); loadUsers();
  }
  var detailUsers = [];
  var detailTotal = 0;
  var detailQuery = "";
  var detailSearchTimer = null;
  var currentDetail = null;
  var SEVERITY_ORDER = ["critical", "high", "medium", "low"];

  function avatarNode(username, className) {
    var node = ui.element(
      "span",
      className || "avatar",
      ((username || "?").trim().charAt(0) || "?").toUpperCase()
    );
    node.setAttribute("aria-hidden", "true");
    return node;
  }

  function renderDetailSummary(users) {
    var container = ui.$("#userdetails-summary");
    if (!container) return;
    ui.clearChildren(container);
    var cards = [
      { label: "Users", value: detailTotal, cls: "" },
      {
        label: "Active accounts",
        value: users.filter(function (u) { return u.is_active; }).length,
        cls: ""
      },
      {
        label: "Administrators",
        value: users.filter(function (u) { return u.role === "admin"; }).length,
        cls: ""
      },
      {
        label: "Never scanned",
        value: users.filter(function (u) { return !u.scan_count; }).length,
        cls: ""
      }
    ];
    cards.forEach(function (card) {
      var node = ui.element("div", "stat-card" + card.cls);
      node.appendChild(ui.element("div", "stat-label", card.label));
      node.appendChild(ui.element("div", "stat-value", String(card.value || 0)));
      container.appendChild(node);
    });
    var count = ui.$("#userdetails-count");
    if (count) {
      count.textContent =
        detailTotal === 1 ? "1 user found." : detailTotal + " users found.";
    }
  }

  function buildUserCard(user) {
    var card = ui.element("article", "user-card");

    var top = ui.element("div", "user-card-top");
    top.appendChild(avatarNode(user.username));
    var identity = ui.element("div");
    identity.appendChild(ui.element("div", "user-card-name", user.username));
    identity.appendChild(ui.element("div", "user-card-email mono", user.email));
    top.appendChild(identity);

    var badges = ui.element("div", "user-card-badges");
    var roleBadge = ui.element(
      "span",
      "role-badge" + (user.role === "admin" ? " is-admin" : ""),
      user.role === "admin" ? "Admin" : "User"
    );
    badges.appendChild(roleBadge);
    badges.appendChild(
      ui.element(
        "span",
        "status-pill " + (user.is_active ? "status-completed" : "status-failed"),
        user.is_active ? "Active" : "Disabled"
      )
    );
    top.appendChild(badges);
    card.appendChild(top);

    var stats = ui.element("div", "user-card-stats");
    [["Scans", user.scan_count || 0], ["Findings", user.finding_count || 0]].forEach(
      function (pair) {
        var item = ui.element("span");
        item.appendChild(ui.element("strong", null, String(pair[1])));
        item.appendChild(document.createTextNode(" " + pair[0]));
        stats.appendChild(item);
      }
    );
    var last = ui.element("span", null, user.last_scan_at ? "Last scan " + ui.formatDate(user.last_scan_at) : "No scans yet");
    stats.appendChild(last);
    card.appendChild(stats);

    var actions = ui.element("div", "user-card-actions");
    var view = ui.element("a", "btn btn-primary btn-sm", "View details");
    view.href = "#/app/user-details/" + user.user_id;
    actions.appendChild(view);
    var pdf = ui.element("button", "btn btn-ghost btn-sm", "Download PDF");
    pdf.type = "button";
    pdf.addEventListener("click", function () {
      ui.downloadUserReport(user.user_id);
    });
    actions.appendChild(pdf);
    card.appendChild(actions);
    return card;
  }

  async function loadDetailUsers() {
    try {
      var data = await SecuScan.api.admin.users(1, 50, detailQuery || undefined);
      detailUsers = data.items || [];
      detailTotal = data.total || 0;
      renderDetailSummary(detailUsers);
      var wrap = ui.$("#userdetails-cards");
      var empty = ui.$("#userdetails-empty");
      ui.clearChildren(wrap);
      if (!detailUsers.length) {
        empty.hidden = false;
        return;
      }
      empty.hidden = true;
      detailUsers.forEach(function (user) {
        wrap.appendChild(buildUserCard(user));
      });
    } catch (err) {
      ui.toast(err.message, "error");
    }
  }

  function chartCard(title) {
    var card = ui.element("section", "chart-card");
    card.appendChild(ui.element("h3", null, title));
    return card;
  }

  function buildDonut(counts) {
    var wrapEl = ui.element("div", "donut-wrap");
    var total = SEVERITY_ORDER.reduce(function (sum, s) { return sum + (counts[s] || 0); }, 0);
    var svgNs = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(svgNs, "svg");
    svg.setAttribute("class", "donut");
    svg.setAttribute("viewBox", "0 0 120 120");
    svg.setAttribute("role", "img");
    svg.setAttribute(
      "aria-label",
      total ? "Findings by severity chart, " + total + " findings" : "No findings"
    );
    var bg = document.createElementNS(svgNs, "circle");
    bg.setAttribute("cx", "60"); bg.setAttribute("cy", "60"); bg.setAttribute("r", "48");
    bg.setAttribute("class", "donut-bg");
    svg.appendChild(bg);
    var colors = { critical: "#f0465a", high: "#f5883e", medium: "#f0c94a", low: "#5b8def" };
    var circumference = 2 * Math.PI * 48;
    var offset = circumference;
    if (total) {
      SEVERITY_ORDER.forEach(function (severity) {
        var count = counts[severity] || 0;
        if (!count) return;
        var length = (count / total) * circumference;
        var circle = document.createElementNS(svgNs, "circle");
        circle.setAttribute("cx", "60"); circle.setAttribute("cy", "60"); circle.setAttribute("r", "48");
        circle.setAttribute("stroke", colors[severity]);
        circle.setAttribute("stroke-dasharray", length + " " + (circumference - length));
        circle.setAttribute("stroke-dashoffset", String(offset));
        var title = document.createElementNS(svgNs, "title");
        title.textContent = ui.severityLabel(severity) + ": " + count;
        circle.appendChild(title);
        svg.appendChild(circle);
        offset -= length;
      });
    }
    wrapEl.appendChild(svg);

    var legend = ui.element("ul", "chart-legend");
    SEVERITY_ORDER.forEach(function (severity) {
      var item = ui.element("li");
      item.appendChild(ui.element("span", "swatch swatch-" + severity));
      item.appendChild(ui.element("span", null, ui.severityLabel(severity)));
      item.appendChild(ui.element("strong", null, String(counts[severity] || 0)));
      legend.appendChild(item);
    });
    wrapEl.appendChild(legend);
    return wrapEl;
  }

  function buildTypeBars(rows) {
    var box = ui.element("div");
    if (!rows || !rows.length) {
      box.appendChild(ui.element("p", "chart-empty", "No findings recorded for this user yet."));
      return box;
    }
    var max = Math.max.apply(null, rows.map(function (r) { return r.count; }));
    rows.forEach(function (row) {
      var line = ui.element("div", "hbar-row");
      line.appendChild(ui.element("span", "hbar-label", row.vuln_type));
      line.appendChild(ui.element("span", "hbar-count", String(row.count)));
      var track = ui.element("div", "hbar-track");
      var fill = ui.element("span", "hbar-fill");
      fill.style.width = Math.max(4, Math.round((row.count / max) * 100)) + "%";
      track.appendChild(fill);
      line.appendChild(track);
      box.appendChild(line);
    });
    return box;
  }

  function buildActivityChart(timeline) {
    var box = ui.element("div");
    var rows = timeline || [];
    var max = rows.reduce(function (m, r) { return Math.max(m, r.scans); }, 0);
    var chart = ui.element("div", "activity-chart");
    chart.setAttribute("role", "img");
    chart.setAttribute("aria-label", "Scans per day for the last 14 days");
    rows.forEach(function (row) {
      var col = ui.element("div", "activity-col");
      var bar = ui.element("div", "activity-bar" + (row.scans ? "" : " is-zero"));
      bar.style.height = max ? Math.max(3, Math.round((row.scans / max) * 100)) + "%" : "2%";
      bar.title = row.date + ": " + row.scans + " scan(s), " + row.findings + " finding(s)";
      col.appendChild(bar);
      chart.appendChild(col);
    });
    box.appendChild(chart);
    var labels = ui.element("div", "activity-labels");
    labels.setAttribute("aria-hidden", "true");
    rows.forEach(function (row, index) {
      var short = index === 0 || index === rows.length - 1 || index % 3 === 0 ? row.date.slice(5) : "";
      labels.appendChild(ui.element("span", null, short));
    });
    box.appendChild(labels);
    box.appendChild(ui.element("p", "activity-legend", "Scans started per day, last 14 days. Hover a bar for exact numbers."));
    return box;
  }

  function buildStatusBreakdown(statuses, stats) {
    var box = ui.element("div", "status-breakdown");
    var rows = [
      ["Completed", statuses.completed || 0, "status-completed"],
      ["Running / queued", stats.active_scans || 0, "status-running"],
      ["Failed", statuses.failed || 0, "status-failed"],
      ["Unique targets", stats.unique_targets || 0, ""],
      ["Avg findings / completed scan", stats.avg_findings_per_completed_scan || 0, ""]
    ];
    rows.forEach(function (row) {
      var line = ui.element("div", "row");
      line.appendChild(ui.element("span", "label", row[0]));
      if (row[2]) line.appendChild(ui.element("span", "status-pill " + row[2], String(row[1])));
      else line.appendChild(ui.element("span", "value", String(row[1])));
      if (row[2]) {
        var value = ui.element("span", "value", "");
        line.appendChild(value);
      }
      box.appendChild(line);
    });
    return box;
  }

  function buildRecentScansTable(scans) {
    var wrap = ui.element("div", "table-wrap");
    var table = ui.element("table", "data-table");
    var thead = document.createElement("thead");
    var headRow = document.createElement("tr");
    ["Target", "Date", "Status", "Findings", "Highest"].forEach(function (label) {
      var th = document.createElement("th");
      th.setAttribute("scope", "col");
      th.textContent = label;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);
    var body = document.createElement("tbody");
    (scans || []).forEach(function (scan) {
      var row = ui.element("tr", "is-clickable");
      var targetCell = ui.element("td", "cell-target");
      var link = ui.element("a", null, scan.target_url);
      link.href = "#/app/results/" + scan.scan_id;
      targetCell.appendChild(link);
      row.appendChild(targetCell);
      row.appendChild(ui.element("td", null, ui.formatDate(scan.started_at || scan.completed_at)));
      row.appendChild(ui.element("td", null, ui.statusLabel(scan.status)));
      row.appendChild(ui.element("td", "mono", String(scan.finding_count || 0)));
      var sevCell = ui.element("td");
      sevCell.appendChild(
        scan.highest_severity ? ui.severityBadge(scan.highest_severity) : document.createTextNode("\u2014")
      );
      row.appendChild(sevCell);
      row.addEventListener("click", function (event) {
        if (event.target.closest("a, button")) return;
        window.location.hash = "#/app/results/" + scan.scan_id;
      });
      body.appendChild(row);
    });
    table.appendChild(body);
    wrap.appendChild(table);
    return wrap;
  }

  function renderUserDetail(data) {
    currentDetail = data;
    var user = data.user;
    var stats = data.stats || {};
    var body = ui.$("#userdetail-body");
    ui.clearChildren(body);
    var isSelf = user.user_id === currentUserId();

    var head = ui.element("div", "userdetail-head");
    head.appendChild(avatarNode(user.username));
    var titleBox = ui.element("div");
    var title = ui.element("h2", "userdetail-title", user.username);
    titleBox.appendChild(title);
    var meta = ui.element("p", "userdetail-meta");
    meta.appendChild(ui.element("span", "mono", user.email));
    meta.appendChild(document.createTextNode(" \u00b7 User #" + user.user_id + " \u00b7 Joined " + ui.formatDate(user.created_at)));
    meta.appendChild(document.createTextNode(" \u00b7 Heavy scans used: " + (user.heavy_scans_used || 0)));
    titleBox.appendChild(meta);
    var badges = ui.element("div", "user-card-badges");
    badges.appendChild(ui.element("span", "role-badge" + (user.role === "admin" ? " is-admin" : ""), user.role === "admin" ? "Admin" : "User"));
    badges.appendChild(ui.element("span", "role-badge" + (user.plan === "pro" ? " is-admin" : ""), user.plan === "pro" ? "Pro" : "Free"));
    badges.appendChild(ui.element("span", "status-pill " + (user.is_active ? "status-completed" : "status-failed"), user.is_active ? "Active" : "Disabled"));
    titleBox.appendChild(badges);
    head.appendChild(titleBox);

    var actions = ui.element("div", "userdetail-actions");
    var pdf = ui.element("button", "btn btn-primary", "Download PDF report");
    pdf.type = "button";
    pdf.title = "Download the full stored report for " + user.username;
    pdf.addEventListener("click", function () { ui.downloadUserReport(user.user_id); });
    actions.appendChild(pdf);

    var roleButton = ui.element("button", "btn btn-ghost", user.role === "admin" ? "Make user" : "Make admin");
    roleButton.type = "button";
    roleButton.disabled = isSelf;
    roleButton.title = isSelf ? "You cannot change your own role" : "";
    roleButton.addEventListener("click", async function () {
      if (isSelf) return;
      var nextRole = user.role === "admin" ? "user" : "admin";
      ui.setBusy(roleButton, true, "Saving\u2026");
      try {
        await SecuScan.api.admin.updateUser(user.user_id, { role: nextRole });
        ui.toast(user.username + " is now " + (nextRole === "admin" ? "an admin." : "a normal user."));
        loadUserDetail(user.user_id);
      } catch (err) { ui.toast(err.message, "error"); }
      finally { ui.setBusy(roleButton, false); }
    });
    actions.appendChild(roleButton);

    var activeButton = ui.element("button", "btn btn-ghost", user.is_active ? "Deactivate account" : "Activate account");
    activeButton.type = "button";
    activeButton.disabled = isSelf;
    activeButton.title = isSelf ? "You cannot deactivate your own account" : "";
    activeButton.addEventListener("click", async function () {
      if (isSelf) return;
      ui.setBusy(activeButton, true, "Saving\u2026");
      try {
        await SecuScan.api.admin.updateUser(user.user_id, { is_active: !user.is_active });
        ui.toast(user.is_active ? user.username + " has been deactivated." : user.username + " is active again.");
        loadUserDetail(user.user_id);
      } catch (err) { ui.toast(err.message, "error"); }
      finally { ui.setBusy(activeButton, false); }
    });
    actions.appendChild(activeButton);

    var planButton = ui.element("button", "btn btn-ghost", user.plan === "pro" ? "Remove Pro" : "Grant Pro");
    planButton.type = "button";
    planButton.title = user.plan === "pro"
      ? "Move this account back to the free plan"
      : "Give this account unlimited heavy scans";
    planButton.addEventListener("click", async function () {
      var nextPlan = user.plan === "pro" ? "free" : "pro";
      ui.setBusy(planButton, true, "Saving\u2026");
      try {
        await SecuScan.api.admin.updateUser(user.user_id, { plan: nextPlan });
        ui.toast(nextPlan === "pro"
          ? user.username + " now has Pro (unlimited heavy scans)."
          : user.username + " is back on the free plan.");
        loadUserDetail(user.user_id);
      } catch (err) { ui.toast(err.message, "error"); }
      finally { ui.setBusy(planButton, false); }
    });
    actions.appendChild(planButton);
    head.appendChild(actions);
    body.appendChild(head);

    var summary = ui.element("div", "summary-cards");
    [
      { label: "Total scans", value: stats.total_scans || 0, cls: "" },
      { label: "Completed scans", value: stats.completed_scans || 0, cls: "" },
      { label: "Total findings", value: stats.total_findings || 0, cls: "" },
      { label: "Critical + high", value: stats.critical_high_findings || 0, cls: " stat-critical" }
    ].forEach(function (card) {
      var node = ui.element("div", "stat-card" + card.cls);
      node.appendChild(ui.element("div", "stat-label", card.label));
      node.appendChild(ui.element("div", "stat-value", String(card.value || 0)));
      summary.appendChild(node);
    });
    body.appendChild(summary);

    var grid = ui.element("div", "chart-grid");
    var donutCard = chartCard("Findings by severity");
    donutCard.appendChild(buildDonut(data.findings_by_severity || {}));
    grid.appendChild(donutCard);

    var statusCard = chartCard("Scan outcomes");
    statusCard.appendChild(buildStatusBreakdown(data.scans_by_status || {}, stats));
    grid.appendChild(statusCard);

    var typeCard = chartCard("Findings by type");
    typeCard.appendChild(buildTypeBars(data.findings_by_type || []));
    grid.appendChild(typeCard);

    var activityCard = chartCard("Activity â€” last 14 days");
    activityCard.appendChild(buildActivityChart(data.activity_last_14_days || []));
    grid.appendChild(activityCard);
    body.appendChild(grid);

    var recentCard = chartCard("Recent scans");
    recentCard.classList.add("wide");
    if (data.recent_scans && data.recent_scans.length) {
      var tableWrap = ui.element("div");
      tableWrap.appendChild(buildRecentScansTable(data.recent_scans));
      recentCard.appendChild(tableWrap);
    } else {
      recentCard.appendChild(ui.element("p", "chart-empty", "This user has not run any scans yet. Their charts will appear here after their first scan."));
    }
    var recentSection = ui.element("div", "chart-grid");
    recentSection.appendChild(recentCard);
    body.appendChild(recentSection);
  }

  async function loadUserDetail(userId) {
    var body = ui.$("#userdetail-body");
    if (body) {
      ui.clearChildren(body);
      body.appendChild(ui.element("p", "muted", "Loading user details\u2026"));
    }
    try {
      var data = await SecuScan.api.admin.userDetail(userId);
      renderUserDetail(data);
    } catch (err) {
      if (body) {
        ui.clearChildren(body);
        body.appendChild(ui.element("p", "muted", "This user could not be loaded. Go back to all users and try again."));
      }
      ui.toast(err.message, "error");
      if (err.status === 404) {
        window.location.hash = "#/app/user-details";
      }
    }
  }

  function openUserDetails(userId) {
    var user = SecuScan.session && SecuScan.session.getUser();
    if (!user || user.role !== "admin") {
      ui.toast("User details is for administrators only.", "error");
      window.location.hash = "#/app/new";
      return;
    }
    var listView = ui.$("#userdetails-list");
    var detailView = ui.$("#userdetails-detail");
    var id = parseInt(userId, 10);
    if (id && id >= 1) {
      listView.hidden = true;
      detailView.hidden = false;
      loadUserDetail(id);
    } else {
      detailView.hidden = true;
      listView.hidden = false;
      loadDetailUsers();
    }
  }

  function initUserDetails() {
    var input = ui.$("#userdetails-search-input");
    if (input) {
      input.addEventListener("input", function () {
        detailQuery = input.value.trim();
        if (detailSearchTimer) window.clearTimeout(detailSearchTimer);
        detailSearchTimer = window.setTimeout(loadDetailUsers, 250);
      });
    }
    var clearButton = ui.$("#userdetails-clear-search");
    if (clearButton) {
      clearButton.addEventListener("click", function () {
        detailQuery = "";
        if (input) { input.value = ""; input.focus(); }
        loadDetailUsers();
      });
    }
  }

  SecuScan.admin = {
    init: init,
    open: open,
    openUserDetails: openUserDetails
  };
})();

