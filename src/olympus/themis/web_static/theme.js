// Runs before the first paint: applies the saved theme and tells the stylesheet
// that the menu can be collapsed. Without JavaScript the page follows the
// operating system's theme and the menu stays open.
(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.add("js");
  try {
    var saved = window.localStorage.getItem("olympus-theme");
    if (saved === "light" || saved === "dark") {
      root.setAttribute("data-theme", saved);
    }
  } catch (error) {
    // Storage may be blocked; the system preference still applies.
  }
})();
