const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const scanLine = document.getElementById("scan-line");
const resultEl = document.getElementById("result");
const errorEl = document.getElementById("error");
const contentToggle = document.getElementById("content-scan-toggle");

const gaugeFill = document.getElementById("gauge-fill");
const gaugeScore = document.getElementById("gauge-score");
const verdictBadge = document.getElementById("verdict-badge");
const verdictUrl = document.getElementById("verdict-url");
const verdictSummary = document.getElementById("verdict-summary");
const categoriesEl = document.getElementById("categories");

const GAUGE_CIRCUMFERENCE = 188.5;

const VERDICT_COPY = {
  safe: "No significant red flags found across threat lists, certificate, address, or content.",
  suspicious: "Some signals suggest caution. Review the details below before entering any information.",
  unsafe: "Multiple strong warning signs detected. We recommend not visiting this site.",
};

const CATEGORY_LABELS = {
  blacklist: "Threat list lookup",
  heuristics: "URL structure",
  ssl: "SSL / TLS certificate",
  content: "Page content",
};

function verdictColor(verdict) {
  if (verdict === "safe") return "#4ade80";
  if (verdict === "suspicious") return "#fbbf24";
  return "#f65a6e";
}

function setLoading(isLoading) {
  scanBtn.disabled = isLoading;
  scanBtn.textContent = isLoading ? "Scanning\u2026" : "Scan";
  scanLine.hidden = !isLoading;
}

function renderCategory(key, data) {
  const wrapper = document.createElement("div");
  wrapper.className = "category";

  if (!data) {
    wrapper.innerHTML = `
      <div class="category-head">
        <span class="category-name">${CATEGORY_LABELS[key] || key}</span>
        <span class="category-score">skipped</span>
      </div>`;
    return wrapper;
  }

  const score = data.score ?? 0;
  const barColor = score >= 70 ? "#f65a6e" : score >= 35 ? "#fbbf24" : "#3fd0c9";

  const flagsHtml = (data.flags || [])
    .map((f) => `<li>${escapeHtml(f)}</li>`)
    .join("");

  wrapper.innerHTML = `
    <div class="category-head">
      <span class="category-name">${CATEGORY_LABELS[key] || key}</span>
      <span class="category-score">${score}/100</span>
    </div>
    <div class="category-bar"><div class="category-bar-fill" style="width:${score}%; background:${barColor}"></div></div>
    <ul class="category-flags">${flagsHtml}</ul>
  `;
  return wrapper;
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function renderResult(result) {
  const { url, risk_score, verdict, categories } = result;

  const color = verdictColor(verdict);
  const offset = GAUGE_CIRCUMFERENCE - (GAUGE_CIRCUMFERENCE * Math.min(risk_score, 100)) / 100;
  gaugeFill.style.stroke = color;
  gaugeFill.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE);
  requestAnimationFrame(() => {
    gaugeFill.style.strokeDashoffset = String(offset);
  });
  gaugeScore.textContent = Math.round(risk_score);

  verdictBadge.className = `verdict-badge ${verdict}`;
  verdictBadge.textContent = verdict;
  verdictUrl.textContent = url;
  verdictSummary.textContent = VERDICT_COPY[verdict] || "";

  categoriesEl.innerHTML = "";
  ["blacklist", "heuristics", "ssl", "content"].forEach((key) => {
    categoriesEl.appendChild(renderCategory(key, categories[key]));
  });

  resultEl.hidden = false;
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  errorEl.hidden = true;
  resultEl.hidden = true;
  setLoading(true);

  try {
    const resp = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: urlInput.value,
        content_scan: contentToggle.checked,
      }),
    });
    const data = await resp.json();

    if (!resp.ok) {
      throw new Error(data.error || "Something went wrong while scanning that URL.");
    }
    renderResult(data);
  } catch (err) {
    errorEl.textContent = err.message;
    errorEl.hidden = false;
  } finally {
    setLoading(false);
  }
});
