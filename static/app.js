(() => {
  const STORAGE_KEY_HISTORY = "scam_shield_history_v1";
  const STORAGE_KEY_GEMINI = "scam_shield_gemini_key";

  let selectedType = "auto";
  let examples = [];
  let lastResult = null;

  const el = (id) => document.getElementById(id);

  const tabs = document.querySelectorAll(".channel-tabs .tab");
  const emailFields = el("email-fields");
  const inputSender = el("input-sender");
  const inputSubject = el("input-subject");
  const inputContent = el("input-content");
  const btnAnalyze = el("btn-analyze");
  const btnClear = el("btn-clear");
  const errorBanner = el("error-banner");
  const examplesList = el("examples-list");
  const resultsSection = el("results-section");
  const emptyState = el("empty-state");

  const gaugeFill = el("gauge-fill");
  const riskScoreValue = el("risk-score-value");
  const threatBadge = el("threat-badge");
  const detectedTypeBadge = el("detected-type-badge");
  const scamTypeTitle = el("scam-type-title");
  const verdictSummary = el("verdict-summary");

  const aiInsightBox = el("ai-insight-box");
  const aiVerdictText = el("ai-verdict-text");
  const aiTacticsList = el("ai-tactics-list");
  const aiNextStep = el("ai-next-step");

  const highlightedText = el("highlighted-text");
  const signalsCount = el("signals-count");
  const signalsList = el("signals-list");
  const guidanceDoList = el("guidance-do-list");
  const guidanceAvoidList = el("guidance-avoid-list");
  const guidanceRecoverList = el("guidance-recover-list");
  const verificationTipText = el("verification-tip-text");
  const tacticsBars = el("tactics-bars");
  const safeReplyText = el("safe-reply-text");
  const batchSection = el("batch-section");
  const batchSummary = el("batch-summary");
  const batchTableWrap = el("batch-table-wrap");

  const historyList = el("history-list");
  const btnClearHistory = el("btn-clear-history");
  const engineStatus = el("engine-status");

  const modalSettings = el("modal-settings");
  const modalGuide = el("modal-guide");
  const inputGeminiKey = el("input-gemini-key");

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function setChannelType(type) {
    selectedType = type;
    tabs.forEach((t) => {
      const active = t.dataset.type === type;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", active ? "true" : "false");
    });
    emailFields.classList.toggle("hidden", type !== "email");
    if (type === "batch") {
      inputContent.placeholder = "Paste multiple URLs or messages (one per line) to triage them all at once...";
    } else {
      inputContent.placeholder = "Paste the suspicious SMS, WhatsApp message, email body, website URL, or job/crypto offer here...";
    }
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => setChannelType(tab.dataset.type));
  });

  function showError(msg) {
    errorBanner.textContent = msg;
    errorBanner.classList.remove("hidden");
  }

  function hideError() {
    errorBanner.classList.add("hidden");
    errorBanner.textContent = "";
  }

  function getGaugeColor(badge) {
    const map = {
      safe: "#10b981",
      low: "#38bdf8",
      medium: "#f59e0b",
      high: "#f97316",
      critical: "#ef4444",
    };
    return map[badge] || "#3b82f6";
  }

  function renderHighlightedContent(rawText, highlights) {
    if (!rawText) {
      highlightedText.textContent = "(No body text provided)";
      return;
    }
    if (!highlights || highlights.length === 0) {
      highlightedText.textContent = rawText;
      return;
    }

    // Build non-overlapping match ranges
    const ranges = [];
    const lowerText = rawText.toLowerCase();
    for (const hl of highlights) {
      const needle = (hl.text || "").toLowerCase();
      if (!needle) continue;
      let startIdx = 0;
      while (startIdx < lowerText.length) {
        const found = lowerText.indexOf(needle, startIdx);
        if (found === -1) break;
        const end = found + needle.length;
        const overlaps = ranges.some((r) => !(end <= r.start || found >= r.end));
        if (!overlaps) {
          ranges.push({
            start: found,
            end,
            severity: hl.severity,
            reason: hl.reason,
          });
        }
        startIdx = end;
      }
    }

    ranges.sort((a, b) => a.start - b.start);

    let html = "";
    let cursor = 0;
    for (const r of ranges) {
      if (r.start > cursor) {
        html += escapeHtml(rawText.slice(cursor, r.start));
      }
      const segment = escapeHtml(rawText.slice(r.start, r.end));
      html += `<mark class="hl-mark hl-${escapeHtml(r.severity)}" title="${escapeHtml(r.reason)}">${segment}</mark>`;
      cursor = r.end;
    }
    if (cursor < rawText.length) {
      html += escapeHtml(rawText.slice(cursor));
    }
    highlightedText.innerHTML = html;
  }

  function renderList(ulEl, items) {
    ulEl.innerHTML = "";
    for (const item of items) {
      const li = document.createElement("li");
      li.textContent = item;
      ulEl.appendChild(li);
    }
  }

  function renderResults(data, submittedText) {
    lastResult = data;
    emptyState.classList.add("hidden");
    batchSection.classList.add("hidden");
    resultsSection.classList.remove("hidden");

    const score = data.risk_score ?? 0;
    const circumference = 314.16;
    const offset = circumference - (score / 100) * circumference;
    gaugeFill.style.strokeDashoffset = String(offset);
    gaugeFill.style.stroke = getGaugeColor(data.threat_badge);
    riskScoreValue.textContent = String(score);

    threatBadge.textContent = data.threat_level;
    threatBadge.className = `threat-badge badge-${data.threat_badge}`;
    detectedTypeBadge.textContent = (data.detected_type || "message").toUpperCase();
    const poweredBy = el("powered-by-badge");
    if (poweredBy) {
      poweredBy.textContent = data.engine === "hybrid" ? "Powered by: Rules + Gemini AI" : "Powered by: Rules only";
    }
    scamTypeTitle.textContent = data.scam_type;
    verdictSummary.textContent = data.summary;

    const disagreementEl = el("disagreement-note");
    if (disagreementEl) {
      if (data.disagreement_note) {
        disagreementEl.textContent = data.disagreement_note;
        disagreementEl.classList.remove("hidden");
      } else {
        disagreementEl.classList.add("hidden");
      }
    }

    if (data.ai_insight && data.ai_insight.plain_summary) {
      aiInsightBox.classList.remove("hidden");
      aiVerdictText.textContent = data.ai_insight.plain_summary;
      aiTacticsList.innerHTML = "";
      for (const tactic of data.ai_insight.manipulation_tactics || []) {
        const span = document.createElement("span");
        span.className = "tactic-chip";
        span.textContent = tactic;
        aiTacticsList.appendChild(span);
      }
      const steps = data.ai_insight.what_to_do || [];
      aiNextStep.textContent = steps.length ? `AI Next Step: ${steps[0]}` : "";
    } else {
      aiInsightBox.classList.add("hidden");
    }

    renderHighlightedContent(submittedText, data.highlights || []);

    const signals = data.signals || [];
    signalsCount.textContent = String(signals.length);
    signalsList.innerHTML = "";

    if (signals.length === 0) {
      signalsList.innerHTML = `<p class="muted">No specific scam indicators were triggered. Continue following standard verification habits.</p>`;
    } else {
      for (const sig of signals) {
        const item = document.createElement("div");
        item.className = "signal-item";

        const evidenceHtml = (sig.evidence || [])
          .map((ev) => `<span class="evidence-chip">${escapeHtml(ev)}</span>`)
          .join("");

        item.innerHTML = `
          <div class="signal-top">
            <span class="signal-title">${escapeHtml(sig.title)}</span>
            <span class="threat-badge badge-${escapeHtml(sig.severity)}">${escapeHtml(sig.severity)}</span>
          </div>
          <div class="signal-cat">${escapeHtml(sig.category)}</div>
          <p class="signal-desc">${escapeHtml(sig.explanation)}</p>
          ${evidenceHtml ? `<div class="evidence-row">${evidenceHtml}</div>` : ""}
        `;
        signalsList.appendChild(item);
      }
    }

    const guidance = data.guidance || {};
    renderList(guidanceDoList, guidance.do || []);
    renderList(guidanceAvoidList, guidance.avoid || []);
    renderList(guidanceRecoverList, guidance.if_already_interacted || []);
    verificationTipText.textContent = data.verification_tip || "";
    safeReplyText.textContent = data.safe_reply || "";

    tacticsBars.innerHTML = "";
    const tactics = data.tactic_scores || {};
    for (const [label, val] of Object.entries(tactics)) {
      const row = document.createElement("div");
      row.className = "tactic-row";
      row.innerHTML = `
        <span>${escapeHtml(label)}</span>
        <div class="tactic-track"><div class="tactic-fill" style="width:${Number(val)}%"></div></div>
        <span>${Number(val)}%</span>
      `;
      tacticsBars.appendChild(row);
    }
  }

  function loadHistory() {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY_HISTORY) || "[]");
    } catch {
      return [];
    }
  }

  function saveHistoryItem(entry) {
    const list = loadHistory();
    list.unshift(entry);
    localStorage.setItem(STORAGE_KEY_HISTORY, JSON.stringify(list.slice(0, 10)));
    renderHistory();
  }

  function updateMetrics(list) {
    el("metric-total").textContent = String(list.length);
    const threats = list.filter((x) => (x.result?.risk_score || 0) >= 28).length;
    const critical = list.filter((x) => x.result?.threat_badge === "critical").length;
    const avg = list.length
      ? Math.round(list.reduce((acc, x) => acc + (x.result?.risk_score || 0), 0) / list.length)
      : 0;
    el("metric-threats").textContent = String(threats);
    el("metric-critical").textContent = String(critical);
    el("metric-avg").textContent = String(avg);
  }

  function renderHistory() {
    const list = loadHistory();
    updateMetrics(list);
    if (list.length === 0) {
      historyList.innerHTML = `<p class="muted">No scans yet. Your recent checks stay in your browser's local storage.</p>`;
      return;
    }

    historyList.innerHTML = "";
    for (const item of list) {
      const row = document.createElement("div");
      row.className = "history-item";
      row.innerHTML = `
        <div class="history-preview">${escapeHtml(item.preview)}</div>
        <div class="history-meta">
          <span class="threat-badge badge-${escapeHtml(item.result.threat_badge)}">${item.result.risk_score}/100</span>
          <span class="muted">${escapeHtml(item.result.scam_type)}</span>
        </div>
      `;
      row.addEventListener("click", () => {
        setChannelType(item.content_type || "auto");
        inputSender.value = item.sender || "";
        inputSubject.value = item.subject || "";
        inputContent.value = item.content || "";
        renderResults(item.result, item.content);
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
      historyList.appendChild(row);
    }
  }

  async function runAnalysis() {
    hideError();
    const content = inputContent.value.trim();
    const sender = inputSender.value.trim();
    const subject = inputSubject.value.trim();

    if (!content && !sender && !subject) {
      showError("Please paste a message, email, URL, or offer to analyze.");
      return;
    }

    btnAnalyze.disabled = true;
    btnAnalyze.textContent = "Analyzing...";

    try {
      if (selectedType === "batch") {
        const items = content.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        const resp = await fetch("/api/analyze-batch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ items }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          showError(data.error || "Batch analysis failed.");
          return;
        }
        emptyState.classList.add("hidden");
        resultsSection.classList.add("hidden");
        batchSection.classList.remove("hidden");
        const rows = (data.results || []).sort((a, b) => b.risk_score - a.risk_score);
        batchSummary.textContent = `${rows.length} item(s) triaged`;
        batchTableWrap.innerHTML = "";
        for (const r of rows) {
          const row = document.createElement("div");
          row.className = "batch-row";
          row.innerHTML = `
            <div class="batch-input">${escapeHtml(r.input)}</div>
            <div class="history-meta">
              <span class="threat-badge badge-${escapeHtml(r.threat_badge)}">${r.risk_score}/100</span>
              <span class="muted">${escapeHtml(r.scam_type)}</span>
            </div>
          `;
          batchTableWrap.appendChild(row);
        }
        return;
      }

      const geminiKey = localStorage.getItem(STORAGE_KEY_GEMINI) || "";
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content,
          content_type: selectedType,
          sender,
          subject,
          gemini_api_key: geminiKey,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showError(data.error || "Analysis failed.");
        return;
      }
      renderResults(data, content || subject || sender);
      saveHistoryItem({
        preview: (content || subject || sender).slice(0, 110),
        content,
        sender,
        subject,
        content_type: selectedType,
        result: data,
      });
    } catch {
      showError("Could not reach the AI Scam Shield backend. Make sure server.py is running.");
    } finally {
      btnAnalyze.disabled = false;
      btnAnalyze.textContent = "Analyze for Scams";
    }
  }

  async function init() {
    renderHistory();

    const savedKey = localStorage.getItem(STORAGE_KEY_GEMINI) || "";
    inputGeminiKey.value = savedKey;
    if (savedKey) {
      engineStatus.textContent = "Local + Gemini AI Ready";
    }

    try {
      const healthResp = await fetch("/api/health");
      if (healthResp.ok) {
        const health = await healthResp.json();
        if (health.gemini_reachable) {
          engineStatus.textContent = "Hybrid engine: rules + Gemini AI";
          engineStatus.className = "status-pill status-pill-hybrid";
        } else {
          engineStatus.textContent = "Rules engine (AI offline)";
          engineStatus.className = "status-pill status-pill-offline";
        }
      }
    } catch {
      // Ignore if offline
    }

    try {
      const exResp = await fetch("/api/examples");
      if (exResp.ok) {
        const exData = await exResp.json();
        examples = exData.examples || [];
        examplesList.innerHTML = "";
        for (const ex of examples) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "chip-btn";
          btn.textContent = ex.label;
          btn.addEventListener("click", () => {
            setChannelType(ex.content_type || "auto");
            inputSender.value = ex.sender || "";
            inputSubject.value = ex.subject || "";
            inputContent.value = ex.content || "";
            runAnalysis();
          });
          examplesList.appendChild(btn);
        }
      }
    } catch {
      // Ignore
    }
  }

  btnAnalyze.addEventListener("click", runAnalysis);

  btnClear.addEventListener("click", () => {
    hideError();
    inputSender.value = "";
    inputSubject.value = "";
    inputContent.value = "";
    resultsSection.classList.add("hidden");
    emptyState.classList.remove("hidden");
  });

  btnClearHistory.addEventListener("click", () => {
    localStorage.removeItem(STORAGE_KEY_HISTORY);
    renderHistory();
  });

  el("btn-copy-reply").addEventListener("click", async () => {
    const text = safeReplyText.textContent || "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      el("btn-copy-reply").textContent = "Copied!";
      setTimeout(() => { el("btn-copy-reply").textContent = "Copy"; }, 1500);
    } catch {
      // Ignore clipboard errors
    }
  });

  el("btn-export-report").addEventListener("click", () => {
    if (!lastResult) return;
    const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `scam-shield-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  // Modals
  const btnSettings = el("btn-settings");
  if (btnSettings) btnSettings.addEventListener("click", () => modalSettings.classList.remove("hidden"));
  el("btn-guide").addEventListener("click", () => modalGuide.classList.remove("hidden"));

  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      el(btn.dataset.close).classList.add("hidden");
    });
  });

  document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
    backdrop.addEventListener("click", () => {
      backdrop.parentElement.classList.add("hidden");
    });
  });

  el("btn-save-settings").addEventListener("click", () => {
    const key = inputGeminiKey.value.trim();
    if (key) {
      localStorage.setItem(STORAGE_KEY_GEMINI, key);
      engineStatus.textContent = "Local + Gemini AI Ready";
    } else {
      localStorage.removeItem(STORAGE_KEY_GEMINI);
      engineStatus.textContent = "Local AI Engine Ready";
    }
    modalSettings.classList.add("hidden");
  });

  init();
})();
