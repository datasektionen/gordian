(() => {
  const yearSelect = document.getElementById("yearSelect");
  const costCentreSelect = document.getElementById("costCentreSelect");
  const showOverspentCheck = document.getElementById("showOverspentCheck");
  const overspentCheckboxContainer = document.getElementById("overspentCheckboxContainer");
  const reportForm = document.getElementById("reportForm");
  const reportError = document.getElementById("reportError");
  const report = document.getElementById("costCentre");
  let request;
  let appliedYear = yearSelect.value;
  let appliedCostCentre = costCentreSelect.value;
  let appliedURL = location.href;

  async function refreshReport(url, fromHistory = false) {
    request?.abort();
    request = new AbortController();
    const { signal } = request;
    reportError.hidden = true;
    report.setAttribute("aria-busy", "true");

    try {
      const response = await fetch(url, { signal });
      if (!response.ok) {
        throw new Error(`Report request failed with status ${response.status}`);
      }
      const html = await response.text();
      if (signal.aborted) return;

      const updatedPage = new DOMParser().parseFromString(html, "text/html");
      const updatedReport = updatedPage.getElementById(report.id);
      const updatedYearSelect = updatedPage.getElementById(yearSelect.id);
      const updatedCostCentreSelect = updatedPage.getElementById(costCentreSelect.id);
      const updatedOverspentCheckboxContainer = updatedPage.getElementById(
        overspentCheckboxContainer.id,
      );
      if (!updatedReport?.querySelector("table") || !updatedYearSelect ||
          !updatedCostCentreSelect || !updatedOverspentCheckboxContainer) {
        throw new Error("Report response did not contain the report and filters");
      }

      if (!fromHistory) {
        url.searchParams.set("year", updatedYearSelect.value);
        url.searchParams.set("cc", updatedCostCentreSelect.value);
        if (url.href !== location.href) history.pushState(null, "", url);
      }

      appliedYear = updatedYearSelect.value;
      appliedCostCentre = updatedCostCentreSelect.value;
      appliedURL = location.href;
      yearSelect.replaceChildren(...updatedYearSelect.children);
      costCentreSelect.replaceChildren(...updatedCostCentreSelect.children);
      yearSelect.value = appliedYear;
      costCentreSelect.value = appliedCostCentre;
      overspentCheckboxContainer.hidden = updatedOverspentCheckboxContainer.hidden;
      if (overspentCheckboxContainer.hidden) showOverspentCheck.checked = false;

      report.replaceChildren(...updatedReport.children);
      applyFilters();
      report.dispatchEvent(new Event("report:updated", { bubbles: true }));
    } catch (error) {
      if (signal.aborted) return;
      console.error("Could not update the results report:", error);
      yearSelect.value = appliedYear;
      costCentreSelect.value = appliedCostCentre;
      if (location.href !== appliedURL) history.replaceState(null, "", appliedURL);
      reportError.textContent = "Kunde inte uppdatera rapporten. Försök igen.";
      reportError.hidden = false;
    } finally {
      if (!signal.aborted) report.removeAttribute("aria-busy");
    }
  }

  function refreshFromSelections() {
    const url = new URL(reportForm.action);
    url.searchParams.set("year", yearSelect.value);
    url.searchParams.set("cc", costCentreSelect.value);
    refreshReport(url);
  }

  yearSelect.addEventListener("change", refreshFromSelections);
  costCentreSelect.addEventListener("change", refreshFromSelections);
  reportForm.addEventListener("submit", (event) => {
    event.preventDefault();
    refreshFromSelections();
  });
  window.addEventListener("popstate", () => {
    refreshReport(new URL(location.href), true);
  });

  function applyFilters() {
    const filteredRows = report.querySelectorAll(
      ".not-overspent-line, .not-overspent-secondary, .not-overspent-costcentre",
    );

    filteredRows.forEach((row) => {
      row.style.display = showOverspentCheck.checked ? "none" : "";
    });
  }

  showOverspentCheck.addEventListener("change", applyFilters);

  applyFilters();
})();
