/* landing.js - the marketing page: hero terminal animation and CTA buttons.
 * The terminal is decorative, so it is built with text nodes and a repeating
 * typing effect that switches off when the visitor prefers reduced motion.
 */
(function () {
  "use strict";

  var SecuScan = (window.SecuScan = window.SecuScan || {});
  var ui = SecuScan.ui;

  var LINES = [
    { text: "$ secuscan scan http://127.0.0.1:8080/", cls: "" },
    { text: "[1/4] crawling 4 pages .......... ok", cls: "" },
    { text: "[2/4] sql injection ............ 1 found", cls: "bad" },
    { text: "[3/4] reflected xss ............ clean", cls: "ok" },
    { text: "[4/4] headers & libraries ...... 3 found", cls: "warn" },
    { text: "report ready: 4 findings", cls: "ok" }
  ];

  var reducedMotion = window.matchMedia
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };

  var timer = null;
  var restartTimer = null;

  function renderInstant(container) {
    ui.clearChildren(container);
    LINES.forEach(function (line) {
      var row = ui.element("div", line.cls ? line.cls : null, line.text);
      container.appendChild(row);
    });
  }

  function typeLines(container) {
    var lineIndex = 0;
    var charIndex = 0;
    var currentRow = null;

    function tick() {
      if (lineIndex >= LINES.length) {
        restartTimer = window.setTimeout(function () {
          ui.clearChildren(container);
          lineIndex = 0;
          charIndex = 0;
          currentRow = null;
          tick();
        }, 4800);
        return;
      }

      var line = LINES[lineIndex];
      if (!currentRow) {
        currentRow = ui.element("div", line.cls ? line.cls : null);
        container.appendChild(currentRow);
      }

      charIndex += 1;
      currentRow.textContent = line.text.slice(0, charIndex);

      if (charIndex >= line.text.length) {
        lineIndex += 1;
        charIndex = 0;
        currentRow = null;
        timer = window.setTimeout(tick, 280);
      } else {
        timer = window.setTimeout(tick, 16);
      }
    }

    tick();
  }

  function startTerminal() {
    var container = ui.$("#hero-terminal-lines");
    if (!container) return;

    stopTerminal();
    if (reducedMotion.matches) {
      renderInstant(container);
      return;
    }
    ui.clearChildren(container);
    typeLines(container);
  }

  function stopTerminal() {
    if (timer) {
      window.clearTimeout(timer);
      timer = null;
    }
    if (restartTimer) {
      window.clearTimeout(restartTimer);
      restartTimer = null;
    }
  }

  function handleAuthButtons() {
    document.addEventListener("click", function (event) {
      var button = event.target.closest("[data-auth]");
      if (!button) return;
      var mode = button.getAttribute("data-auth");
      if (mode === "register") {
        window.location.hash = "#/register";
      } else {
        window.location.hash = "#/login";
      }
    });
  }

  function handleSectionLinks() {
    ui.$$(".landing-nav a").forEach(function (link) {
      link.addEventListener("click", function (event) {
        var id = link.getAttribute("href");
        if (!id || id.charAt(0) !== "#") return;
        var target = document.getElementById(id.slice(1));
        if (!target) return;
        event.preventDefault();
        target.scrollIntoView({ behavior: reducedMotion.matches ? "auto" : "smooth" });
      });
    });
  }

  function init() {
    handleAuthButtons();
    handleSectionLinks();
    startTerminal();

    if (typeof reducedMotion.addEventListener === "function") {
      reducedMotion.addEventListener("change", startTerminal);
    } else if (typeof reducedMotion.addListener === "function") {
      reducedMotion.addListener(startTerminal);
    }
  }

  SecuScan.landing = {
    init: init,
    start: startTerminal,
    stop: stopTerminal
  };
})();
