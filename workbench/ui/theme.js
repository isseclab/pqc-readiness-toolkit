// Applies the saved theme before the page paints. No saved choice = follow the computer's setting.
(function () {
  try {
    var t = localStorage.getItem("pqc-theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) { /* storage unavailable: follow the system */ }
})();
