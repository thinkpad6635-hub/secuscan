/* main.js - app bootstrap, session state and the tiny hash router.
 *
 * Routes:
 *   #/                      landing page
 *   #/login  #/register     auth screen
 *   #/app/new               new scan (default inside the app)
 *   #/app/history           scan history
 *   #/app/results/<id>      scan results
 *   #/app/settings          account settings
 *   #/app/admin             admin panel
 *   #/app/user-details      admin: all users (cards)
 *   #/app/user-details/<id> admin: one user's profile and charts
 */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var state = { user: null };
  var PANELS = ["new", "history", "results", "settings", "admin", "userdetails"];
  var TITLES = {
    new: "New scan",
    history: "Scan history",
    results: "Scan results",
    settings: "Account settings",
    admin: "Admin panel",
    userdetails: "User details"
  };
  var EYEBROWS = {
    admin: "Administration",
    userdetails: "Administration"
  };

  /* ------------------------------------------------------------- Session */

  function getUser() {
    return state.user;
  }

  function setUser(user) {
    state.user = user || null;
    var name = ui.$("#user-name");
    var role = ui.$("#user-role");
    var adminNav = ui.$("#nav-admin");
    var userDetailsNav = ui.$("#nav-user-details");

    var avatar = ui.$("#user-avatar");
    if (user) {
      name.textContent = user.username;
      role.textContent = user.role === "admin" ? "Administrator" : "Member";
      if (avatar) {
        avatar.textContent = (user.username || "?").trim().charAt(0).toUpperCase();
      }
    } else {
      name.textContent = "\u2014";
      role.textContent = "";
      if (avatar) avatar.textContent = "?";
    }
    adminNav.hidden = !(user && user.role === "admin");
    if (userDetailsNav) {
      userDetailsNav.hidden = !(user && user.role === "admin");
    }
  }

  async function refreshSession() {
    try {
      var data = await SecuScan.api.auth.me();
      setUser(data.user);
    } catch (err) {
      setUser(null);
      if (err.status && err.status !== 401) {
        ui.toast("Could not check your session. Some actions may fail.", "error");
      }
    }
  }

  async function logout() {
    var button = ui.$("#logout-button");
    ui.setBusy(button, true, "Logging out\u2026");
    try {
      await SecuScan.api.auth.logout();
    } catch (err) {
      if (err.status !== 401) {
        ui.toast(err.message, "error");
        ui.setBusy(button, false);
        return;
      }
    }
    setUser(null);
    ui.setBusy(button, false);
    window.location.hash = "#/";
  }

  /* -------------------------------------------------------------- Router */

  function showView(name) {
    ui.$("#view-landing").hidden = name !== "landing";
    ui.$("#view-auth").hidden = name !== "auth";
    ui.$("#view-app").hidden = name !== "app";

    if (name === "landing") {
      SecuScan.landing.start();
    } else {
      SecuScan.landing.stop();
    }
  }

  function showPanel(name) {
    PANELS.forEach(function (panel) {
      ui.$("#panel-" + panel).hidden = panel !== name;
    });

    var eyebrow = ui.$("#view-eyebrow");
    var topAction = ui.$("#topbar-new-scan");
    var eyebrowText = EYEBROWS[name] || "";
    var adminView = name === "admin" || name === "userdetails";

    ui.$("#view-title").textContent = TITLES[name] || "SecuScan";
    eyebrow.textContent = eyebrowText;
    eyebrow.hidden = !eyebrowText;
    topAction.hidden = name === "new" || adminView;
    document.title = (TITLES[name] || "SecuScan") + " \u00b7 SecuScan";

    var sidebarBrand = document.querySelector(".sidebar .brand");
    var sidebarNote = document.querySelector(".sidebar-note");
    if (sidebarBrand) sidebarBrand.setAttribute("href", adminView ? "#/app/admin" : "#/app/new");
    if (sidebarNote) sidebarNote.hidden = adminView;

    ui.$$("[data-nav]").forEach(function (link) {
      var nav = link.getAttribute("data-nav");
      var active = nav === name;
      var userNav = nav === "new" || nav === "history" || nav === "settings";
      var adminOnly = nav === "admin" || nav === "userdetails";
      var isAdmin = !!(state.user && state.user.role === "admin");
      if (adminOnly) {
        link.hidden = !isAdmin;
      } else {
        link.hidden = adminView && userNav;
      }
      link.classList.toggle("is-active", active);
      if (active) {
        link.setAttribute("aria-current", "page");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  }

  function parseHash() {
    var raw = window.location.hash.replace(/^#\/?/, "");
    if (!raw) return { name: "landing" };
    if (raw === "login" || raw === "register") {
      return { name: "auth", mode: raw };
    }
    if (raw === "app" || raw.indexOf("app/") === 0) {
      var parts = raw.split("/");
      var section = parts[1] || "new";
      if (section === "results") {
        return { name: "app", panel: "results", scanId: parts[2] };
      }
      if (section === "user-details") {
        return { name: "app", panel: "userdetails", userId: parts[2] };
      }
      if (["new", "history", "settings", "admin"].indexOf(section) === -1) {
        section = "new";
      }
      return { name: "app", panel: section };
    }
    return { name: "landing" };
  }

  async function route() {
    var target = parseHash();

    if (SecuScan.scan) SecuScan.scan.leave();
    if (SecuScan.results) SecuScan.results.leave();

    if (target.name === "landing") {
      showView("landing");
      document.title = "SecuScan \u00b7 web application vulnerability scanner";
      return;
    }

    if (target.name === "auth") {
      if (state.user) {
        window.location.hash = "#/app/new";
        return;
      }
      showView("auth");
      document.title = (target.mode === "register" ? "Create account" : "Log in") + " \u00b7 SecuScan";
      SecuScan.auth.open(target.mode);
      return;
    }

    if (!state.user) {
      window.location.hash = "#/login";
      return;
    }

    if (
      (target.panel === "admin" || target.panel === "userdetails") &&
      state.user.role !== "admin"
    ) {
      ui.toast("This section is for administrators only.", "error");
      window.location.hash = "#/app/new";
      return;
    }

    if (
      state.user.role === "admin" &&
      ["new", "history", "settings"].indexOf(target.panel) !== -1
    ) {
      window.location.hash = "#/app/admin";
      return;
    }

    showView("app");
    showPanel(target.panel);
    window.scrollTo(0, 0);

    if (target.panel === "new") {
      SecuScan.scan.open();
    } else if (target.panel === "history") {
      SecuScan.history.open();
    } else if (target.panel === "results") {
      SecuScan.results.open(target.scanId);
    } else if (target.panel === "settings") {
      SecuScan.settings.open();
    } else if (target.panel === "admin") {
      SecuScan.admin.open();
    } else if (target.panel === "userdetails") {
      SecuScan.admin.openUserDetails(target.userId);
    }
  }

  function onUnauthorized() {
    var wasSignedIn = !!state.user;
    setUser(null);
    if (window.location.hash.indexOf("#/app") === 0) {
      ui.toast("Your session expired. Log in again to continue.", "error");
      window.location.hash = "#/login";
    } else if (wasSignedIn) {
      ui.toast("Your session expired. Log in again.", "error");
    }
  }

  function init() {
    SecuScan.landing.init();
    SecuScan.auth.init();
    SecuScan.scan.init();
    SecuScan.results.init();
    SecuScan.history.init();
    SecuScan.settings.init();
    SecuScan.admin.init();

    SecuScan.session = {
      getUser: getUser,
      setUser: setUser,
      refresh: refreshSession,
      logout: logout
    };

    ui.$("#logout-button").addEventListener("click", logout);
    document.addEventListener("secuscan:unauthorized", onUnauthorized);
    window.addEventListener("hashchange", route);

    refreshSession().then(route);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
