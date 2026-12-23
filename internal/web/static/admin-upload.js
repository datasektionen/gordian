const budgetUploadForm = document.getElementById("budget-upload-form");
const budgetFile = budgetUploadForm.elements.namedItem("budgetFile");
const uploadButtons = budgetUploadForm.querySelectorAll('button[type="submit"]');

function updateUploadButton() {
  for (const button of uploadButtons) {
    button.disabled = budgetFile.files.length === 0;
  }
}

budgetFile.addEventListener("change", updateUploadButton);
window.addEventListener("pageshow", updateUploadButton);
updateUploadButton();
