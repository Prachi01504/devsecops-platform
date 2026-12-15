// New Scan page logic: tab switching, ZIP upload, and Git URL submission

const tabZip = document.getElementById("tab-zip");
const tabGit = document.getElementById("tab-git");
const zipForm = document.getElementById("zip-form");
const gitForm = document.getElementById("git-form");
const spinner = document.getElementById("scan-spinner");
const errorBox = document.getElementById("scan-error");

function setScanning(isScanning) {
  spinner.classList.toggle("hidden", !isScanning);
  document.getElementById("zip-submit").disabled = isScanning;
  document.getElementById("git-submit").disabled = isScanning;
  if (isScanning) {
    errorBox.classList.add("hidden");
    errorBox.textContent = "";
  }
}

function showError(msg) {
  errorBox.textContent = msg;
  errorBox.classList.remove("hidden");
}

tabZip.addEventListener("click", () => {
  tabZip.classList.add("active");
  tabGit.classList.remove("active");
  zipForm.classList.remove("hidden");
  gitForm.classList.add("hidden");
});

tabGit.addEventListener("click", () => {
  tabGit.classList.add("active");
  tabZip.classList.remove("active");
  gitForm.classList.remove("hidden");
  zipForm.classList.add("hidden");
});

zipForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileInput = document.getElementById("zip-file");
  const projectName = document.getElementById("zip-project-name").value.trim();

  if (!fileInput.files || fileInput.files.length === 0) {
    showError("Please choose a .zip file to scan.");
    return;
  }

  const formData = new FormData();
  formData.append("file", fileInput.files[0]);
  if (projectName) {
    formData.append("project_name", projectName);
  }

  setScanning(true);
  try {
    const scan = await apiFetch("/api/scans/upload", {
      method: "POST",
      body: formData,
    });
    window.location.href = `/result.html?id=${scan.id}`;
  } catch (err) {
    showError(err.message);
  } finally {
    setScanning(false);
  }
});

gitForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const repoUrl = document.getElementById("git-url").value.trim();
  const projectName = document.getElementById("git-project-name").value.trim();

  setScanning(true);
  try {
    const scan = await apiFetch("/api/scans/repo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        repo_url: repoUrl,
        project_name: projectName || null,
      }),
    });
    window.location.href = `/result.html?id=${scan.id}`;
  } catch (err) {
    showError(err.message);
  } finally {
    setScanning(false);
  }
});
