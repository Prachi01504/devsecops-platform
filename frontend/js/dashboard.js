// Dashboard logic: loads /api/stats and renders stat cards + 3 Chart.js charts

let severityChartInstance = null;
let trendChartInstance = null;
let categoryChartInstance = null;

async function loadDashboard() {
  try {
    const data = await apiFetch("/api/stats");
    document.getElementById("stat-total-scans").textContent = data.total_scans;
    document.getElementById("stat-total-findings").textContent = data.total_findings;
    document.getElementById("stat-critical").textContent = data.critical_count;
    document.getElementById("stat-blocked").textContent = data.blocked_builds;

    renderSeverityChart(data.severity_counts);
    renderTrendChart(data.trend);
    renderCategoryChart(data.top_categories);
    renderRecentScans(data.recent_scans);
  } catch (err) {
    document.getElementById("recent-scans-body").innerHTML =
      `<tr><td colspan="7">Error loading dashboard: ${escapeHtml(err.message)}</td></tr>`;
  }
}

function renderSeverityChart(counts) {
  const ctx = document.getElementById("severityChart").getContext("2d");
  if (severityChartInstance) severityChartInstance.destroy();

  severityChartInstance = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
      datasets: [{
        data: [
          counts.CRITICAL || 0,
          counts.HIGH || 0,
          counts.MEDIUM || 0,
          counts.LOW || 0,
          counts.INFO || 0,
        ],
        backgroundColor: ["#7f1d1d", "#dc2626", "#ea580c", "#ca8a04", "#64748b"],
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom" } },
    },
  });
}

function renderTrendChart(trend) {
  const ctx = document.getElementById("trendChart").getContext("2d");
  if (trendChartInstance) trendChartInstance.destroy();

  trendChartInstance = new Chart(ctx, {
    type: "line",
    data: {
      labels: trend.map((t) => t.label),
      datasets: [{
        label: "Security Score",
        data: trend.map((t) => t.score),
        borderColor: "#2563eb",
        backgroundColor: "rgba(37, 99, 235, 0.15)",
        fill: true,
        tension: 0.25,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: { y: { min: 0, max: 100 } },
    },
  });
}

function renderCategoryChart(categories) {
  const ctx = document.getElementById("categoryChart").getContext("2d");
  if (categoryChartInstance) categoryChartInstance.destroy();

  categoryChartInstance = new Chart(ctx, {
    type: "bar",
    data: {
      labels: categories.map((c) => c.category),
      datasets: [{
        label: "Findings",
        data: categories.map((c) => c.count),
        backgroundColor: "#0f172a",
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
    },
  });
}

function renderRecentScans(scans) {
  const tbody = document.getElementById("recent-scans-body");
  if (!scans || scans.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7">No scans yet. Start a scan to see results.</td></tr>';
    return;
  }

  tbody.innerHTML = scans
    .map(
      (s) => `
      <tr class="clickable" onclick="window.location.href='/result.html?id=${s.id}'">
        <td>#${s.id}</td>
        <td><strong>${escapeHtml(s.project_name)}</strong></td>
        <td>${escapeHtml(s.source_type.toUpperCase())}</td>
        <td><strong>${s.score}/100</strong></td>
        <td>${s.total_findings}</td>
        <td>${gateBadge(s.gate_status)}</td>
        <td>${escapeHtml(formatDate(s.created_at))}</td>
      </tr>`
    )
    .join("");
}

document.addEventListener("DOMContentLoaded", loadDashboard);
