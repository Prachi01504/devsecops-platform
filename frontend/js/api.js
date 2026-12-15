// Shared API helper functions used across all frontend pages

async function apiFetch(url, options = {}) {
  const response = await fetch(url, options);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      if (data && data.detail) {
        message = data.detail;
      }
    } catch (_) {
      // Ignore JSON parse errors on non-JSON responses
    }
    throw new Error(message);
  }
  return response.json();
}

function escapeHtml(text) {
  if (text === null || text === undefined) return "";
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function formatDate(isoStr) {
  if (!isoStr) return "-";
  const d = new Date(isoStr);
  return Number.isNaN(d.getTime()) ? isoStr : d.toLocaleString();
}

function gateBadge(status) {
  const safe = escapeHtml(status || "PASS");
  return `<span class="badge gate-${safe}">${safe}</span>`;
}

function severityBadge(severity) {
  const safe = escapeHtml(severity || "INFO");
  return `<span class="badge sev-${safe}">${safe}</span>`;
}
