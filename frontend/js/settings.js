/* settings.js - profile and password forms for the signed-in user. */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  function fillProfile(user) {
    if (!user) return;
    ui.$("#settings-username").value = user.username || "";
    ui.$("#settings-email").value = user.email || "";
  }

  async function refresh() {
    try {
      var data = await SecuScan.api.auth.me();
      if (SecuScan.session) SecuScan.session.setUser(data.user);
      fillProfile(data.user);
    } catch (err) {
      if (err.status !== 401) ui.toast(err.message, "error");
    }
    loadSubscription();
  }

  function renderSubscription(subscription) {
    if (!subscription) return;
    var badge = ui.$("#subscription-plan-badge");
    var summary = ui.$("#subscription-summary");
    var track = ui.$("#subscription-quota-track");
    var fill = ui.$("#subscription-quota-fill");
    var upgrade = ui.$("#subscription-upgrade");
    var cancel = ui.$("#subscription-cancel");
    if (badge) {
      badge.textContent = subscription.is_pro ? "Pro" : "Free";
      badge.classList.toggle("is-admin", !!subscription.is_pro);
    }
    if (summary) {
      if (subscription.unlimited_heavy && !subscription.is_pro) {
        summary.textContent = "Administrator account: heavy scans are unlimited.";
      } else if (subscription.is_pro) {
        summary.textContent = "Pro plan: unlimited heavy scans (50 pages, 600 requests) with deeper probes in every module.";
      } else {
        summary.textContent =
          "Free plan: " + subscription.heavy_scans_remaining + " of " +
          subscription.heavy_free_limit + " heavy scans left. Normal scans are unlimited.";
      }
    }
    if (track && fill) {
      if (subscription.unlimited_heavy) {
        track.hidden = true;
      } else {
        track.hidden = false;
        var usedPct = Math.min(100, Math.round(
          (subscription.heavy_scans_used / subscription.heavy_free_limit) * 100
        ));
        fill.style.width = usedPct + "%";
        fill.classList.toggle("is-low", subscription.heavy_scans_remaining <= 1);
      }
    }
    if (upgrade) upgrade.hidden = !!subscription.is_pro;
    if (cancel) cancel.hidden = !subscription.is_pro;
  }

  async function loadSubscription() {
    try {
      var data = await SecuScan.api.subscriptions.me();
      renderSubscription(data.subscription);
    } catch (err) {
      /* The card keeps its loading text; the server enforces the plan anyway. */
    }
  }

  async function onUpgrade() {
    var button = ui.$("#subscription-upgrade");
    ui.setBusy(button, true, "Upgrading\u2026");
    try {
      var data = await SecuScan.api.subscriptions.checkout();
      renderSubscription(data.subscription);
      refresh();
      ui.toast("You are on Pro now. Heavy scans are unlimited.");
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      ui.setBusy(button, false);
    }
  }

  async function onCancel() {
    var button = ui.$("#subscription-cancel");
    ui.setBusy(button, true, "Cancelling\u2026");
    try {
      var data = await SecuScan.api.subscriptions.cancel();
      renderSubscription(data.subscription);
      refresh();
      ui.toast("Pro cancelled. You are back on the free plan.");
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      ui.setBusy(button, false);
    }
  }

  async function onProfileSubmit(event) {
    event.preventDefault();
    var username = ui.$("#settings-username").value.trim();
    var email = ui.$("#settings-email").value.trim();

    if (!username || !email) {
      ui.toast("Enter both a username and an email address.", "error");
      return;
    }

    var button = ui.$("#profile-submit");
    ui.setBusy(button, true, "Saving\u2026");
    try {
      var data = await SecuScan.api.auth.update({ username: username, email: email });
      if (SecuScan.session) SecuScan.session.setUser(data.user);
      fillProfile(data.user);
      ui.toast("Profile updated.");
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      ui.setBusy(button, false);
    }
  }

  async function onPasswordSubmit(event) {
    event.preventDefault();
    var current = ui.$("#settings-current-password").value;
    var next = ui.$("#settings-new-password").value;

    if (!current || !next) {
      ui.toast("Enter your current password and the new password.", "error");
      return;
    }
    if (next.length < 8) {
      ui.toast("The new password must be at least 8 characters long.", "error");
      return;
    }

    var button = ui.$("#password-submit");
    ui.setBusy(button, true, "Changing\u2026");
    try {
      await SecuScan.api.auth.update({
        current_password: current,
        new_password: next
      });
      ui.$("#password-form").reset();
      ui.toast("Password changed. Use the new password next time you log in.");
    } catch (err) {
      ui.toast(err.message, "error");
    } finally {
      ui.setBusy(button, false);
    }
  }

  function init() {
    ui.$("#profile-form").addEventListener("submit", onProfileSubmit);
    ui.$("#password-form").addEventListener("submit", onPasswordSubmit);
    var upgrade = ui.$("#subscription-upgrade");
    if (upgrade) upgrade.addEventListener("click", onUpgrade);
    var cancel = ui.$("#subscription-cancel");
    if (cancel) cancel.addEventListener("click", onCancel);
  }

  function open() {
    var user = SecuScan.session && SecuScan.session.getUser();
    var subCard = ui.$("#subscription-card");
    var isAdmin = !!(user && user.role === "admin");

    ui.$("#password-form").reset();
    if (user) fillProfile(user);

    if (subCard) subCard.hidden = isAdmin;
    if (isAdmin) return;

    refresh();
  }

  SecuScan.settings = {
    init: init,
    open: open
  };
})();
