// Header behaviour: collapsible menu, one open group at a time, theme choice.
(function () {
  "use strict";
  var root = document.documentElement;
  var toggle = document.querySelector(".menu-toggle");
  var nav = document.getElementById("primary-nav");

  if (nav) {
    var groups = Array.prototype.slice.call(nav.querySelectorAll("details"));
    var setMenu = function (open) {
      toggle.setAttribute("aria-expanded", String(open));
      nav.classList.toggle("open", open);
    };
    var closeGroups = function (except) {
      groups.forEach(function (group) {
        if (group !== except) { group.open = false; }
      });
    };
    toggle.addEventListener("click", function () {
      setMenu(toggle.getAttribute("aria-expanded") !== "true");
    });
    groups.forEach(function (group) {
      group.addEventListener("toggle", function () {
        if (group.open) { closeGroups(group); }
      });
    });
    document.addEventListener("keydown", function (event) {
      if (event.key !== "Escape") { return; }
      var open = nav.querySelector("details[open]");
      if (open) {
        // Focus returns to the control that opened what just closed.
        var inside = open.contains(document.activeElement);
        open.open = false;
        if (inside) { open.querySelector("summary").focus(); }
      } else if (nav.classList.contains("open")) {
        setMenu(false);
        toggle.focus();
      }
    });
    document.addEventListener("click", function (event) {
      if (!event.target.closest(".topbar")) {
        closeGroups(null);
        setMenu(false);
      }
    });
    nav.addEventListener("focusout", function (event) {
      if (event.relatedTarget && !nav.contains(event.relatedTarget)) { closeGroups(null); }
    });
  }

  var theme = document.querySelector(".theme-toggle");
  var system = window.matchMedia("(prefers-color-scheme: dark)");
  function isDark() {
    var chosen = root.getAttribute("data-theme");
    return chosen ? chosen === "dark" : system.matches;
  }
  function label() {
    // The label names the theme the button switches to.
    var name = theme.getAttribute(isDark() ? "data-light" : "data-dark");
    theme.setAttribute("aria-label", name);
    theme.title = name;
  }
  theme.hidden = false;
  label();
  system.addEventListener("change", label);
  theme.addEventListener("click", function () {
    var next = isDark() ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try {
      window.localStorage.setItem("olympus-theme", next);
    } catch (error) {
      // The choice lasts for this page only when storage is blocked.
    }
    label();
  });
})();
