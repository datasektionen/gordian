(() => {
  const dropdown = document.querySelector(".budget-year-dropdown");
  if (!dropdown) return;

  const button = dropdown.querySelector("button");
  const options = document.getElementById(button.getAttribute("aria-controls"));
  function setOpen(open) {
    options.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
  }

  button.addEventListener("click", () => setOpen(options.hidden));
  dropdown.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !options.hidden) {
      setOpen(false);
      button.focus();
    }
  });
  function closeOutside(event) {
    if (!dropdown.contains(event.target)) setOpen(false);
  }
  document.addEventListener("focusin", closeOutside);
  document.addEventListener("click", closeOutside);
})();
