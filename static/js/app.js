document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("scanForm");
    if (!form) {
        return;
    }

    const button = document.getElementById("scanButton");
    const spinner = document.getElementById("scanSpinner");
    const text = document.getElementById("scanText");

    form.addEventListener("submit", () => {
        if (button) {
            button.disabled = true;
            button.textContent = "Scanning...";
        }
        if (spinner) {
            spinner.classList.remove("d-none");
        }
        if (text) {
            text.classList.remove("d-none");
        }
    });
});
