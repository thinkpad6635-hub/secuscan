/* auth.js - login and registration forms.
 * Validation errors are shown inline next to the field; server errors that
 * cannot be tied to one field (wrong credentials, throttling) use the banner.
 */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
  var USERNAME_RE = /^[A-Za-z0-9_.-]{3,50}$/;
  var banner = null;

  function showBanner(message, kind) {
    if (!banner) return;
    banner.textContent = message;
    banner.className = "banner " + (kind === "success" ? "banner-success" : "banner-error");
    banner.hidden = false;
  }

  function hideBanner() {
    if (!banner) return;
    banner.hidden = true;
    banner.textContent = "";
  }

  function setError(fieldId, message) {
    var input = ui.$("#" + fieldId);
    var error = ui.$("#" + fieldId + "-error");
    if (!input || !error) return;
    error.textContent = message;
    error.hidden = !message;
    if (message) {
      input.setAttribute("aria-invalid", "true");
    } else {
      input.removeAttribute("aria-invalid");
    }
  }

  function clearErrors(form) {
    ui.$$(".field-error", form).forEach(function (error) {
      error.textContent = "";
      error.hidden = true;
    });
    ui.$$("input", form).forEach(function (input) {
      input.removeAttribute("aria-invalid");
    });
  }

  function setTab(mode) {
    var login = mode !== "register";
    ui.$$(".tabs [data-tab]").forEach(function (tab) {
      var active = tab.getAttribute("data-tab") === (login ? "login" : "register");
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
      tab.tabIndex = active ? 0 : -1;
    });
    ui.$("#form-login").hidden = !login;
    ui.$("#form-register").hidden = login;
    var title = ui.$("#auth-title");
    var subtitle = ui.$("#auth-subtitle");
    if (title) title.textContent = login ? "Welcome back" : "Create your account";
    if (subtitle) {
      subtitle.textContent = login
        ? "Log in to run scans and read your reports."
        : "One account for scans, findings and PDF reports.";
    }
    var loginSubmit = ui.$("#login-submit");
    var registerSubmit = ui.$("#register-submit");
    if (loginSubmit) loginSubmit.textContent = "Log in";
    if (registerSubmit) registerSubmit.textContent = "Create account";
  }

  function initPasswordToggles() {
    ui.$$("[data-password-toggle]").forEach(function (button) {
      button.addEventListener("click", function () {
        var input = document.getElementById(button.getAttribute("data-password-toggle"));
        if (!input) return;
        var showing = input.type === "text";
        input.type = showing ? "password" : "text";
        button.textContent = showing ? "Show" : "Hide";
        button.setAttribute("aria-pressed", showing ? "false" : "true");
        button.setAttribute("aria-label", showing ? "Show password" : "Hide password");
        input.focus();
      });
    });
  }

  function updatePasswordMeter() {
    var input = ui.$("#register-password");
    var meter = ui.$("#register-password-meter");
    var label = ui.$("#register-password-meter-label");
    if (!input || !meter || !label) return;
    var value = input.value || "";
    if (!value) {
      meter.hidden = true;
      meter.className = "password-meter";
      label.hidden = true;
      label.textContent = "";
      return;
    }
    var score = 0;
    if (value.length >= 8) score += 1;
    if (value.length >= 12) score += 1;
    if (/[A-Za-z]/.test(value) && /\d/.test(value)) score += 1;
    if (/[^A-Za-z0-9]/.test(value)) score += 1;
    var levels = [
      { cls: "is-weak", text: "Weak password. Add length, a digit and a symbol." },
      { cls: "is-weak", text: "Weak password. Add length, a digit and a symbol." },
      { cls: "is-fair", text: "Fair. A longer password would be stronger." },
      { cls: "is-good", text: "Good password." },
      { cls: "is-strong", text: "Strong password." }
    ];
    var level = levels[score];
    meter.hidden = false;
    meter.className = "password-meter " + level.cls;
    label.hidden = false;
    label.textContent = level.text;
  }

  function open(mode) {
    hideBanner();
    clearErrors(ui.$("#form-login"));
    clearErrors(ui.$("#form-register"));
    setTab(mode);
    updatePasswordMeter();
  }

  function mapServerError(err, prefix) {
    var message = err.message || "The request failed. Please try again.";

    if (err.status === 400 || err.status === 409) {
      if (/password/i.test(message)) {
        setError(prefix + "-password", message);
        return;
      }
      if (/email/i.test(message)) {
        setError(prefix + "-email", message);
        return;
      }
      if (/username/i.test(message)) {
        setError(prefix + "-username", message);
        return;
      }
    }
    showBanner(message);
  }

  async function onLogin(event) {
    event.preventDefault();
    var form = ui.$("#form-login");
    hideBanner();
    clearErrors(form);

    var email = ui.$("#login-email").value.trim();
    var password = ui.$("#login-password").value;

    if (!email) {
      setError("login-email", "Enter your email address.");
      ui.$("#login-email").focus();
      return;
    }
    if (!EMAIL_RE.test(email)) {
      setError("login-email", "Enter a valid email address.");
      ui.$("#login-email").focus();
      return;
    }
    if (!password) {
      setError("login-password", "Enter your password.");
      ui.$("#login-password").focus();
      return;
    }

    var button = ui.$("#login-submit");
    ui.setBusy(button, true, "Logging in\u2026");
    try {
      var data = await SecuScan.api.auth.login(email, password);
      if (SecuScan.session) SecuScan.session.setUser(data.user);
      form.reset();
      window.location.hash = data.user.role === "admin" ? "#/app/admin" : "#/app/new";
    } catch (err) {
      mapServerError(err, "login");
    } finally {
      ui.setBusy(button, false);
    }
  }

  async function onRegister(event) {
    event.preventDefault();
    var form = ui.$("#form-register");
    hideBanner();
    clearErrors(form);

    var username = ui.$("#register-username").value.trim();
    var email = ui.$("#register-email").value.trim();
    var password = ui.$("#register-password").value;
    var valid = true;

    if (!username) {
      setError("register-username", "Choose a username.");
      valid = false;
    } else if (!USERNAME_RE.test(username)) {
      setError(
        "register-username",
        "Use 3-50 characters: letters, numbers, dot, dash or underscore."
      );
      valid = false;
    }

    if (!email) {
      setError("register-email", "Enter your email address.");
      valid = false;
    } else if (!EMAIL_RE.test(email)) {
      setError("register-email", "Enter a valid email address.");
      valid = false;
    }

    if (!password) {
      setError("register-password", "Choose a password.");
      valid = false;
    } else if (password.length < 8) {
      setError("register-password", "Use at least 8 characters.");
      valid = false;
    } else if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
      setError("register-password", "Include at least one letter and one digit.");
      valid = false;
    }

    if (!valid) {
      var firstInvalid = form.querySelector('[aria-invalid="true"]');
      if (firstInvalid) firstInvalid.focus();
      return;
    }

    var button = ui.$("#register-submit");
    ui.setBusy(button, true, "Creating account\u2026");
    try {
      var data = await SecuScan.api.auth.register({
        username: username,
        email: email,
        password: password
      });
      if (SecuScan.session) SecuScan.session.setUser(data.user);
      form.reset();
      showBanner("Account created. Taking you to the scanner\u2026", "success");
      window.location.hash = data.user.role === "admin" ? "#/app/admin" : "#/app/new";
    } catch (err) {
      mapServerError(err, "register");
    } finally {
      ui.setBusy(button, false);
    }
  }

  function init() {
    banner = ui.$("#auth-banner");
    initPasswordToggles();
    var registerPassword = ui.$("#register-password");
    if (registerPassword) {
      registerPassword.addEventListener("input", updatePasswordMeter);
    }
    ui.$("#form-login").addEventListener("submit", onLogin);
    ui.$("#form-register").addEventListener("submit", onRegister);

    ui.$$("#form-login input, #form-register input").forEach(function (input) {
      input.addEventListener("input", function () {
        setError(input.id, "");
        hideBanner();
      });
    });

    ui.$$(".tabs [data-tab]").forEach(function (tab) {
      tab.addEventListener("click", function () {
        var mode = tab.getAttribute("data-tab");
        hideBanner();
        clearErrors(ui.$("#form-login"));
        clearErrors(ui.$("#form-register"));
        setTab(mode);
        window.location.hash = mode === "register" ? "#/register" : "#/login";
        var form = mode === "register" ? ui.$("#form-register") : ui.$("#form-login");
        var firstInput = form.querySelector("input");
        if (firstInput) firstInput.focus();
      });
    });
  }

  SecuScan.auth = {
    init: init,
    open: open
  };
})();
