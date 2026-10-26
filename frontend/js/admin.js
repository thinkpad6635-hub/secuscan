/* admin.js - administrator screens: platform stats, all scans, all users.
 * Every action is re-checked by the backend; the UI only hides controls that
 * would obviously fail (changing your own role or deactivating yourself).
 */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var PER_PAGE = 20;
  var scansPage = 1;
  var scansTotal = 0;
  var usersPage = 1;
  var usersTotal = 0;
  var loadingScans = false;
  var loadingUsers = false;
  var activeTab = "scans";

  function currentUserId() {
    var user = SecuScan.session && SecuScan.session.getUser();
    return user ? user.user_id : null;
  }

  function showTab(name) {
    activeTab = name === "users" ? "users" : "scans";
    ui.$$("[data-admin-tab]").forEach(function (tab) {
      var active = tab.getAttribute("data-admin-tab") === activeTab;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });
    ui.$("#admin-scans").hidden = activeTab !== "scans";
    ui.$("#admin-users").hidden = activeTab !== "users";
  }

  function renderStats(stats) {
    var container = ui.$("#admin-stats");
    ui.clearChildren(container);
    var critical = (stats.findings_by_severity && stats.findings_by_severity.critical) || 0;

    var cards = [
      { label: "Total users", value: stats.total_users, cls: "" },
      { label: "Total scans", value: stats.total_scans, cls: "" },
      { label: "Scans last 7 days", value: stats.scans_last_7_days, cls: "" },
      { label: "Critical findings", value: critical, cls: " stat-critical" }
    ];

    cards.forEach(function (card) {
      var node = ui.element("div", "stat-card" + card.cls);
      node.appendChild(ui.element("div", "stat-label", card.label));
      node.appendChild(ui.element("div", "stat-value", String(card.value || 0)));
      container.appendChild(node);
    });
  }

  async function loadStats() {
    try {
      var stats = await SecuScan.api.admin.stats();
      renderStats(stats);
    } catch (err) {
      ui.toast(err.message, "error");
    }
  }

  function updateScansPagination() {
    var pages = Math.max(1, Math.ceil(scansTotal / PER_PAGE));
    var nav = ui.$("#admin-scans-page").closest(".pagination");
    nav.hidden = scansTotal <= PER_PAGE;
    ui.$("#admin-scans-page").textContent = "Page " + scansPage + " of " + pages;
    ui.$("#admin-scans-prev").disabled = scansPage <= 1;
    ui.$("#admin-scans-next").disabled = scansPage >= pages;
  }

  function updateUsersPagination() {
    var pages = Math.max(1, Math.ceil(usersTotal / PER_PAGE));
    var nav = ui.$("#admin-users-page").closest(".pagination");
    nav.hidden = usersTotal <= PER_PAGE;
    ui.$("#admin-users-page").textContent = "Page " + usersPage + " of " + pages;
    ui.$("#admin-users-prev").disabled = usersPage <= 1;
    ui.$("#admin-users-next").disabled = usersPage >= pages;
  }

  function emptyRow(body, columns, message) {
    var row = ui.element("tr");
    var cell = ui.element("td", "muted", message);
    cell.colSpan = columns;
    row.appendChild(cell);
    body.appendChild(row);
  }

  function buildScanRow(scan) {
    var row = ui.element("tr", "is-clickable");

    var target = ui.element("td", "cell-target");
    var link = ui.element("a", null, scan.target_url);
    link.href = "#/app/results/" + scan.scan_id;
    target.appendChild(link);
    row.appendChild(target);

    row.appendChild(ui.element("td", null, scan.username || "\u2014"));
    row.appendChild(ui.element("td", null, ui.statusLabel(scan.status)));
    row.appendChild(ui.element("td", "mono", String(scan.finding_count || 0)));
    row.appendChild(ui.element("td", null, ui.formatDate(scan.started_at || scan.completed_at)));

    row.addEventListener("click", function (event) {
      if (event.target.closest("a, button")) return;
      window.location.hash = "#/app/results/" + scan.scan_id;
    });
    return row;
  }

  async function changeUser(user, payload, button, label) {
    var ok = await ui.confirm(label.title, label.message, label.confirm);
    if (!ok) return;

    ui.setBusy(button, true, "Saving\u2026");
    try {
      await SecuScan.api.admin.updateUser(user.user_id, payload);
      ui.toast(label.done);
      loadUsers();
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      ui.setBusy(button, false);
    }
  }

  function buildUserRow(user) {
    var isSelf = user.user_id === currentUserId();
    var row = ui.element("tr");

    row.appendChild(ui.element("td", null, user.username));
    row.appendChild(ui.element("td", "cell-target", user.email));
    row.appendChild(ui.element("td", "mono", user.role));
    row.appendChild(ui.element("td", "mono", String(user.scan_count || 0)));
    row.appendChild(ui.element("td", null, user.is_active ? "Active" : "Disabled"));

    var actions = ui.element("td");

    var roleButton = ui.element(
      "button",
      "btn btn-ghost btn-sm",
      user.role === "admin" ? "Make user" : "Make admin"
    );
    roleButton.type = "button";
    roleButton.disabled = isSelf;
    if (!isSelf) {
      roleButton.addEventListener("click", function () {
        var nextRole = user.role === "admin" ? "user" : "admin";
        changeUser(
          user,
          { role: nextRole },
          roleButton,
          {
            title: nextRole === "admin" ? "Grant admin access?" : "Remove admin access?",
            message:
              user.username + " will " +
              (nextRole === "admin" ? "be able to see every scan and manage users." : "become a normal user."),
            confirm: nextRole === "admin" ? "Make admin" : "Make user",
            done: user.username + " is now " + (nextRole === "admin" ? "an admin." : "a normal user.")
          }
        );
      });
    }
    actions.appendChild(roleButton);

    var activeButton = ui.element(
      "button",
      "btn btn-ghost btn-sm",
      user.is_active ? "Deactivate" : "Activate"
    );
    activeButton.type = "button";
    activeButton.disabled = isSelf;
    if (!isSelf) {
      activeButton.addEventListener("click", function () {
        var activate = !user.is_active;
        changeUser(
          user,
          { is_active: activate },
          activeButton,
          {
            title: activate ? "Activate this account?" : "Deactivate this account?",
            message: activate
              ? user.username + " will be able to log in again."
              : user.username + " will be signed out and blocked from logging in.",
            confirm: activate ? "Activate" : "Deactivate",
            done: user.username + (activate ? " is active again." : " has been deactivated.")
          }
        );
      });
    }
    actions.appendChild(document.createTextNode(" "));
    actions.appendChild(activeButton);

    row.appendChild(actions);
    return row;
  }

  async function loadScans() {
    if (loadingScans) return;
    loadingScans = true;
    try {
      var data = await SecuScan.api.admin.scans(scansPage, PER_PAGE);
      scansTotal = data.total;
      var body = ui.$("#admin-scans-body");
      ui.clearChildren(body);
      if (!data.items.length) {
        emptyRow(body, 5, "No scans yet.");
      } else {
        data.items.forEach(function (scan) {
          body.appendChild(buildScanRow(scan));
        });
      }
      updateScansPagination();
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      loadingScans = false;
    }
  }

  async function loadUsers() {
    if (loadingUsers) return;
    loadingUsers = true;
    try {
      var data = await SecuScan.api.admin.users(usersPage, PER_PAGE);
      usersTotal = data.total;
      var body = ui.$("#admin-users-body");
      ui.clearChildren(body);
      if (!data.items.length) {
        emptyRow(body, 6, "No users yet.");
      } else {
        data.items.forEach(function (user) {
          body.appendChild(buildUserRow(user));
        });
      }
      updateUsersPagination();
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      loadingUsers = false;
    }
  }

  function init() {
    ui.$$("[data-admin-tab]").forEach(function (tab) {
      tab.addEventListener("click", function () {
        showTab(tab.getAttribute("data-admin-tab"));
      });
    });

    ui.$("#admin-scans-prev").addEventListener("click", function () {
      if (scansPage <= 1) return;
      scansPage -= 1;
      loadScans();
    });
    ui.$("#admin-scans-next").addEventListener("click", function () {
      scansPage += 1;
      loadScans();
    });
    ui.$("#admin-users-prev").addEventListener("click", function () {
      if (usersPage <= 1) return;
      usersPage -= 1;
      loadUsers();
    });
    ui.$("#admin-users-next").addEventListener("click", function () {
      usersPage += 1;
      loadUsers();
    });
  }

  function open() {
    var user = SecuScan.session && SecuScan.session.getUser();
    if (!user || user.role !== "admin") {
      ui.toast("The admin panel is for administrators only.", "error");
      window.location.hash = "#/app/new";
      return;
    }
    scansPage = 1;
    usersPage = 1;
    showTab(activeTab);
    loadStats();
    loadScans();
    loadUsers();
  }

  SecuScan.admin = {
    init: init,
    open: open
  };
})();
