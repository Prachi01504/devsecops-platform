// Scan Result page logic: loads scan details, filters findings, and expands details

let scanId = null;

async function loadResultPage() {
  const params = new URLSearchParams(window.location.search);
  scanId = params.get("id");

  if (!scanId) {
    document.getElementById("res-project-name").textContent = "No Scan Selected";
    document.getElementById("findings-body").innerHTML =
      '<tr><td colspan="4">Please pick a scan from <a href="/history.html">Scan History</a>.</td></tr>';
    return;
  }

  document.getElementById("btn-download-json").href = `/api/scans/${scanId}/report.json`;
  document.getElementById("btn-download-html").href = `/api/scans/${scanId}/report.html`;

  try {
    const scan = await apiFetch(`/api/scans/${scanId}`);
    document.getElementById("res-project-name").textContent = scan.project_name;
    document.getElementById("res-meta").textContent =
      `Scan #${scan.id} • Source: ${scan.source_type.toUpperCase()} • Duration: ${scan.duration_sec}s • ${formatDate(scan.created_at)}`;
    document.getElementById("res-gate").innerHTML = gateBadge(scan.gate_status);
    document.getElementById("res-score").textContent = `${scan.score} / 100`;
    document.getElementById("res-total").textContent = scan.total_findings;
    document.getElementById("res-counts").textContent =
      `${scan.critical} / ${scan.high} / ${scan.medium} / ${scan.low} / ${scan.info}`;
    document.getElementById("res-summary").textContent = scan.summary;
    document.getElementById("res-reason").textContent = scan.gate_reason;

    renderFindings(scan.findings);
  } catch (err) {
    document.getElementById("res-project-name").textContent = "Scan Load Failed";
    document.getElementById("findings-body").innerHTML =
      `<tr><td colspan="4">${escapeHtml(err.message)}</td></tr>`;
  }
}

async function applyFilters() {
  if (!scanId) return;
  const sev = document.getElementById("filter-severity").value;
  const cat = document.getElementById("filter-category").value;
  const query = new URLSearchParams();
  if (sev) query.set("severity", sev);
  if (cat) query.set("category", cat);

  try {
    const findings = await apiFetch(`/api/scans/${scanId}/findings?${query.toString()}`);
    renderFindings(findings);
  } catch (err) {
    document.getElementById("findings-body").innerHTML =
      `<tr><td colspan="4">${escapeHtml(err.message)}</td></tr>`;
  }
}

function renderFindings(findings) {
  const tbody = document.getElementById("findings-body");
  if (!findings || findings.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4">No findings match the current filter.</td></tr>';
    return;
  }

  tbody.innerHTML = findings
    .map((f, idx) => {
      const sourceBadge = f.ai_generated
        ? '<span class="badge badge-ai">AI</span>'
        : '<span class="badge badge-rule">Rule-based</span>';
      return `
        <tr class="clickable" onclick="toggleDetail(${idx})">
          <td>${severityBadge(f.severity)}</td>
          <td><code>${escapeHtml(f.file_path)}:${f.line_no}</code></td>
          <td>
            <strong>${escapeHtml(f.rule_id)}</strong>: ${escapeHtml(f.title)}
            <div style="font-size: 12px; color: #64748b;">${escapeHtml(f.category)}</div>
          </td>
          <td>${sourceBadge}</td>
        </tr>
        <tr id="detail-${idx}" class="finding-detail-row hidden">
          <td colspan="4">
            <div class="detail-panel">
              <div><strong>Code Snippet:</strong><pre class="code-block">${escapeHtml(f.snippet)}</pre></div>
              <div><strong>Explanation:</strong> ${escapeHtml(f.explanation)}</div>
              <div><strong>Risk Priority:</strong> ${escapeHtml(f.risk_priority)}</div>
              <div><strong>Fix Suggestion:</strong> ${escapeHtml(f.fix_suggestion)}</div>
              <div><strong>Secure Code Example:</strong><pre class="code-block">${escapeHtml(f.secure_example)}</pre></div>
            </div>
          </td>
        </tr>`;
    })
    .join("");
}

function toggleDetail(idx) {
  const row = document.getElementById(`detail-${idx}`);
  if (row) {
    row.classList.toggle("hidden");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadResultPage();
  document.getElementById("filter-severity").addEventListener("change", applyFilters);
  document.getElementById("filter-category").addEventListener("change", applyFilters);
});
