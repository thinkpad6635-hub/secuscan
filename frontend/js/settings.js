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
  }

  function open() {
    ui.$("#password-form").reset();
    if (SecuScan.session && SecuScan.session.getUser()) {
      fillProfile(SecuScan.session.getUser());
    }
    refresh();
  }

  SecuScan.settings = {
    init: init,
    open: open
  };
})();
