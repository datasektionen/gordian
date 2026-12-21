const configScript = document.currentScript;
const loggedIn = configScript.dataset.loggedIn === "true";
const links = [
  { str: "Hem", href: "/" },
  { str: "Rambudget", href: "/framebudget" },
  { str: "Resultatrapport", href: "/resultreport" },
  { str: "Tidigare Budgetar", href: "/history" },
  { str: "Cashflow", href: "https://cashflow.datasektionen.se/" },
];

if (configScript.dataset.canAdmin === "true") {
  links.push({ str: "Administrera", href: "/admin" });
}

window.methone_conf = {
  system_name: "GOrdian",
  color_scheme: "blue_grey",
  login_text: loggedIn ? "Logga ut" : "Logga in",
  login_href: loggedIn ? "/logout" : "/login",
  links,
};
