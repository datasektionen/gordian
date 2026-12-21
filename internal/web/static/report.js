(() => {
  const yearSelect = document.getElementById("yearSelect");
  const costCentreSelect = document.getElementById("costCentreSelect");
  const showUnspentCheck = document.getElementById("showUnspentCheck");
  const showOverspentCheck = document.getElementById("showOverspentCheck");
  const reportForm = document.getElementById("reportForm");
  const reportError = document.getElementById("reportError");
  let latestCostCentreRequest = 0;

  yearSelect.addEventListener("change", async () => {
    const requestId = ++latestCostCentreRequest;
    const selectedCostCentre = costCentreSelect.value;
    reportError.hidden = true;

    try {
      const response = await fetch(
        `/api/CostCentresByYear?year=${encodeURIComponent(yearSelect.value)}`,
      );
      if (!response.ok) {
        throw new Error(`Cost-centre request failed with status ${response.status}`);
      }

      const costCentres = await response.json();
      if (!Array.isArray(costCentres)) {
        throw new Error("Cost-centre response was not a list");
      }
      if (requestId !== latestCostCentreRequest) return;

      const options = [
        new Option("Alla", "Alla"),
        ...costCentres.map((costCentre) => new Option(costCentre, costCentre)),
      ];
      costCentreSelect.replaceChildren(...options);
      costCentreSelect.value = costCentres.includes(selectedCostCentre)
        ? selectedCostCentre
        : "Alla";
    } catch (error) {
      if (requestId !== latestCostCentreRequest) return;
      console.error("Could not fetch cost centres for the selected year:", error);
      reportError.textContent =
        "Kunde inte hämta resultatställena för valt år. Försök igen.";
      reportError.hidden = false;
    }
  });

  function applyFilters() {
    const showUnspent = showUnspentCheck.checked;
    const showOnlyOverspent = showOverspentCheck.checked;
    const filteredRows = document.querySelectorAll(
      ".unspent-line, .unspent-section, .not-overspent-line, " +
        ".not-overspent-secondary, .not-overspent-costcentre",
    );

    filteredRows.forEach((row) => {
      const isUnspent =
        row.classList.contains("unspent-line") ||
        row.classList.contains("unspent-section");
      const isNotOverspent = [
        "not-overspent-line",
        "not-overspent-secondary",
        "not-overspent-costcentre",
      ].some((className) => row.classList.contains(className));
      row.style.display =
        (!showUnspent && isUnspent) || (showOnlyOverspent && isNotOverspent)
          ? "none"
          : "";
    });
  }

  showUnspentCheck.addEventListener("change", () => {
    if (showUnspentCheck.checked) showOverspentCheck.checked = false;
    applyFilters();
  });

  showOverspentCheck.addEventListener("change", () => {
    if (showOverspentCheck.checked) showUnspentCheck.checked = false;
    applyFilters();
  });

  applyFilters();
})();
