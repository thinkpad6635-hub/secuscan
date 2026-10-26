/* history.js - the user's scan list with pagination and delete.
 * Rows are built with textContent (never innerHTML) because target URLs come
 * from user input.
 */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var PER_PAGE = 10;
  var page = 1;
  var total = 0;
  var loading = false;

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
    row.appendChild(targetCell);

    row.appendChild(ui.element("td", null, ui.formatDate(scan.started_at || scan.completed_at)));

    var countCell = ui.element("td", "mono", String(scan.finding_total || 0));
    row.appendChild(countCell);

    var severityCell = ui.element("td");
    if (scan.highest_severity) {
      severityCell.appendChild(ui.severityBadge(scan.highest_severity));
    } else {
      severityCell.textContent = "\u2014";
    }
    row.appendChild(severityCell);

    var actions = ui.element("td");
    var view = ui.element("a", "btn btn-ghost btn-sm", "View");
    view.href = "#/app/results/" + scan.scan_id;
    actions.appendChild(view);

    var remove = ui.element("button", "btn btn-ghost btn-sm", "Delete");
    remove.type = "button";
    remove.addEventListener("click", function (event) {
      event.preventDefault();
      event.stopPropagation();
      removeScan(scan);
    });
    actions.appendChild(document.createTextNode(" "));
    actions.appendChild(remove);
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
    items.forEach(function (scan) {
      body.appendChild(buildRow(scan));
    });
    updatePagination();
  }

  async function load() {
    if (loading) return;
    loading = true;
    try {
      var data = await SecuScan.api.scans.list(page, PER_PAGE);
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
    ui.$("#history-prev").addEventListener("click", function () {
      if (page <= 1) return;
      page -= 1;
      load();
    });
    ui.$("#history-next").addEventListener("click", function () {
      page += 1;
      load();
    });
  }

  function open() {
    page = 1;
    ui.$("#history-table").closest(".table-wrap").hidden = true;
    ui.$("#history-empty").hidden = true;
    ui.$("#history-pagination").hidden = true;
    load();
  }

  SecuScan.history = {
    init: init,
    open: open
  };
})();
