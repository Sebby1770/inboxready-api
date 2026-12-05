const fileInput = document.querySelector("#portfolio-file");
const textarea = document.querySelector("#domain-list");
const feedback = document.querySelector("#file-feedback");
fileInput.closest(".import-file").hidden = false;
fileInput.addEventListener("change", async () => {
  const file = fileInput.files[0];
  if (!file) return;
  if (file.size > Number(fileInput.dataset.maxBytes)) {
    feedback.textContent = "Choose a file of 64 KiB or less.";
    return;
  }
  try {
    const source = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
    if (fileInput.files[0] !== file) return;
    textarea.value = source;
    feedback.textContent = "File loaded. Preview the list to review each domain.";
  } catch {
    feedback.textContent = "Could not read this file. Choose a UTF-8 CSV or paste the list.";
  }
});
