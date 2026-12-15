// Scan History page logic: search/filter scans, open results, and delete scans

async function loadHistory(projectFilter = "") {
  const tbody = document.getElementById("history-body");
  const url = projectFilter
    ? `/api/scans?project=${encodeURIComponent(projectFilter)}`
    : "/api/scans";

  try {
    const scans = await apiFetch(url);
    if (!scans || scans.length === 0) {
      tbody.innerHTML = '<tr><td colspan="9">No matching scans found.</td></tr>';
      return;
    }

    tbody.innerHTML = scans
      .map(
        (s) => `
        <tr>
          <td>#${s.id}</td>
          <td><strong>${escapeHtml(s.project_name)}</strong></td>
          <td>${escapeHtml(s.source_type.toUpperCase())}</td>
          <td>${s.score}/100</td>
          <td>${s.total_findings}</td>
          <td>${s.critical} / ${s.high}</td>
          <td>${gateBadge(s.gate_status)}</td>
          <td>${escapeHtml(formatDate(s.created_at))}</td>
          <td style="display: flex; gap: 8px;">
            <a class="btn btn-secondary" style="padding: 5px 10px; font-size: 12px;" href="/result.html?id=${s.id}">View</a>
            <button class="btn btn-danger" type="button" onclick="removeScan(${s.id})">Delete</button>
          </td>
        </tr>`
      )
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="9">Error loading history: ${escapeHtml(err.message)}</td></tr>`;
  }
}

async function removeScan(scanId) {
  if (!confirm(`Delete scan #${scanId}? This cannot be undone.`)) {
    return;
  }
  try {
    await apiFetch(`/api/scans/${scanId}`, { method: "DELETE" });
    const currentFilter = document.getElementById("search-project").value.trim();
    await loadHistory(currentFilter);
  } catch (err) {
    alert(`Failed to delete scan: ${err.message}`);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadHistory();
  const searchInput = document.getElementById("search-project");
  document.getElementById("btn-search").addEventListener("click", () => {
    loadHistory(searchInput.value.trim());
  });
  document.getElementById("btn-reset").addEventListener("click", () => {
    searchInput.value = "";
    loadHistory("");
  });
  searchInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      loadHistory(searchInput.value.trim());
    }
  });
});
