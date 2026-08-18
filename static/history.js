const tbody = document.getElementById("history-body");

function fmtTime(iso) {
  try {
    return new Date(iso).toISOString().replace("T", " ").slice(0, 19);
  } catch {
    return iso;
  }
}

async function loadHistory() {
  try {
    const resp = await fetch("/api/history?limit=100");
    const rows = await resp.json();

    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-row">No scans yet. Run one from the Scan tab.</td></tr>`;
      return;
    }

    tbody.innerHTML = rows
      .map(
        (r) => `
      <tr>
        <td><span class="pill ${r.verdict}">${r.verdict}</span></td>
        <td class="url-cell" title="${escapeHtml(r.url)}">${escapeHtml(r.url)}</td>
        <td class="score-cell">${r.risk_score}</td>
        <td class="time-cell">${fmtTime(r.timestamp)}</td>
      </tr>`
      )
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-row">Could not load history: ${err.message}</td></tr>`;
  }
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

loadHistory();
