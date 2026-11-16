"use strict";

const brief = document.querySelector(".field-manual textarea");
const copy = document.querySelector("[data-copy-brief]");
const printReport = document.querySelector("[data-print-report]");
if (brief && copy && printReport) {
  copy.hidden = false;
  printReport.hidden = false;
  printReport.addEventListener("click", () => window.print());
  copy.addEventListener("click", async () => {
    const feedback = document.querySelector("[data-copy-status]");
    try {
      await navigator.clipboard.writeText(brief.value);
      feedback.textContent = "Brief copied.";
    } catch {
      brief.closest("details").open = true;
      brief.focus();
      brief.select();
      feedback.textContent = "Brief selected. Use your device's copy command.";
    }
  });
}
