const budgetUploadForm = document.getElementById("budget-upload-form");
const budgetFile = budgetUploadForm.elements.namedItem("budgetFile");
const uploadButton = budgetUploadForm.querySelector('input[type="submit"]');

function updateUploadButton() {
  uploadButton.disabled = budgetFile.files.length === 0;
}

budgetFile.addEventListener("change", updateUploadButton);
window.addEventListener("pageshow", updateUploadButton);
updateUploadButton();
