(function () {
  const mobile = window.matchMedia("(max-width: 720px)");

  const hiddenCells = (row) =>
    [...row.cells].filter(
      (cell) =>
        cell.classList.contains("hide-on-mobile") && cell.textContent.trim(),
    );

  function buildDetails(row, labels) {
    const details = document.createElement("tr");

    details.className = row.className.replace("expandable", "").trim();
    details.classList.add("row-details");

    const cell = details.insertCell();

    cell.colSpan = [...row.cells].filter(
      (c) => getComputedStyle(c).display !== "none",
    ).length;
    const list = document.createElement("dl");
    for (const hidden of hiddenCells(row)) {
      const term = document.createElement("dt");
      term.textContent = labels[hidden.cellIndex] || "";
      const value = document.createElement("dd");
      value.textContent = hidden.textContent.trim().replace(/\s+/g, " ");
      value.className = hidden.className
        .replace(/hide-on-mobile|cost-left/g, "")
        .trim();
      list.append(term, value);
    }
    cell.append(list);
    return details;
  }

  function toggle(row, labels) {
    if (!mobile.matches) return;
    const next = row.nextElementSibling;
    if (next && next.classList.contains("row-details")) {
      next.remove();
      row.setAttribute("aria-expanded", "false");
    } else {
      row.after(buildDetails(row, labels));
      row.setAttribute("aria-expanded", "true");
    }
  }

  function setup(table) {
    const labelRow = table.querySelector("tr.column-labels");
    if (!labelRow) return;
    const labels = [...labelRow.cells].map((cell) => cell.textContent.trim());
    const rows = [...table.rows].filter(
      (row) => row !== labelRow && hiddenCells(row).length,
    );
    if (!rows.length) return;

    const hint = document.createElement("p");
    hint.className = "table-details-hint";
    hint.textContent = "Tryck på en rad för mer information";
    table.before(hint);

    for (const row of rows) {
      row.classList.add("expandable");
      row.setAttribute("aria-expanded", "false");
      row.addEventListener("click", () => toggle(row, labels));
      row.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          toggle(row, labels);
        }
      });
    }
  }

  function updateFocusable() {
    for (const row of document.querySelectorAll("#costCentre tr.expandable")) {
      if (mobile.matches) row.tabIndex = 0;
      else {
        row.removeAttribute("tabindex");
        const details = row.nextElementSibling;
        if (details && details.classList.contains("row-details")) {
          details.remove();
          row.setAttribute("aria-expanded", "false");
        }
      }
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("#costCentre table").forEach(setup);
    updateFocusable();
    mobile.addEventListener("change", updateFocusable);
  });

  document.addEventListener("report:updated", (event) => {
    event.target.querySelectorAll("table").forEach(setup);
    updateFocusable();
  });
})();
