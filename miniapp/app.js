/* Alfarouk Cyber Lab — Telegram Mini App (zero build step, strict XSS escaping, CloudStorage v6.9+ safe) */

(() => {
  "use strict";

  const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;
  if (tg) {
    tg.ready();
    tg.expand();
    try { tg.setHeaderColor("#040709"); } catch (_) {}
    try { tg.setBackgroundColor("#040709"); } catch (_) {}
  }

  const FAV_KEY = "alfarouk_vault_favorites_v1";

  const state = {
    items: [],
    tracks: [],
    activeTrack: "all",
    search: "",
    sort: "score",
    onlyGems: false,
    onlyLegendary: false,
    onlyGreen: false,
    onlyWindows: false,
    favorites: new Set(),
    selected: null,
  };

  const els = {
    brandTitle: document.getElementById("brandTitle"),
    headerMeta: document.getElementById("headerMeta"),
    syncStamp: document.getElementById("syncStamp"),
    totalBadge: document.getElementById("totalBadge"),
    searchInput: document.getElementById("searchInput"),
    clearSearch: document.getElementById("clearSearch"),
    trackChips: document.getElementById("trackChips"),
    filterGems: document.getElementById("filterGems"),
    filterLegendary: document.getElementById("filterLegendary"),
    filterGreen: document.getElementById("filterGreen"),
    filterWindows: document.getElementById("filterWindows"),
    cardsGrid: document.getElementById("cardsGrid"),
    emptyState: document.getElementById("emptyState"),
    resetFiltersBtn: document.getElementById("resetFiltersBtn"),
    sheetBackdrop: document.getElementById("sheetBackdrop"),
    detailSheet: document.getElementById("detailSheet"),
    sheetHandle: document.getElementById("sheetHandle"),
    sheetContent: document.getElementById("sheetContent"),
    sheetActions: document.getElementById("sheetActions"),
    toast: document.getElementById("toast"),
  };

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeUrl(url) {
    const s = String(url || "").trim();
    return s.startsWith("https://") || s.startsWith("http://") ? s : "#";
  }

  function fmtNum(n) {
    const num = Number(n || 0);
    if (num >= 1000) return `${(num / 1000).toFixed(num >= 10000 ? 0 : 1)}k`;
    return String(Math.round(num));
  }

  function fmtExact(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  function riskLabel(level) {
    if (level === "green") return "🟢 نظيف";
    if (level === "red") return "🔴 خطر";
    return "🟡 مراجعة";
  }

  function tierBadge(tier) {
    if (tier === "hidden_gem") return `<span class="tag gem">💎 مدفونة</span>`;
    if (tier === "legendary") return `<span class="tag legend">🔥 أسطوري</span>`;
    return "";
  }

  function haptic(type = "light") {
    try {
      if (tg && tg.HapticFeedback) {
        if (type === "success") tg.HapticFeedback.notificationOccurred("success");
        else tg.HapticFeedback.impactOccurred(type);
      }
    } catch (_) {}
  }

  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add("hidden"), 2200);
  }

  function hasCloudStorage() {
    return Boolean(
      tg &&
      tg.CloudStorage &&
      typeof tg.isVersionAtLeast === "function" &&
      tg.isVersionAtLeast("6.9") &&
      typeof tg.CloudStorage.getItem === "function"
    );
  }

  function loadFavorites() {
    try {
      const localRaw = localStorage.getItem(FAV_KEY);
      if (localRaw) JSON.parse(localRaw).forEach((x) => state.favorites.add(x));
    } catch (_) {}

    if (hasCloudStorage()) {
      try {
        tg.CloudStorage.getItem(FAV_KEY, (err, value) => {
          if (!err && value) {
            try {
              const list = JSON.parse(value);
              if (Array.isArray(list)) {
                list.forEach((x) => state.favorites.add(x));
                renderAll();
              }
            } catch (_) {}
          }
        });
      } catch (_) {}
    }
  }

  function persistFavorites() {
    const raw = JSON.stringify(Array.from(state.favorites));
    try { localStorage.setItem(FAV_KEY, raw); } catch (_) {}
    if (hasCloudStorage()) {
      try { tg.CloudStorage.setItem(FAV_KEY, raw, () => {}); } catch (_) {}
    }
  }

  function toggleFavorite(fullName) {
    haptic("medium");
    if (state.favorites.has(fullName)) {
      state.favorites.delete(fullName);
      showToast("[ - ] أُزيلت من الترسانة المفضلة");
    } else {
      state.favorites.add(fullName);
      showToast("[ + ] حُفظت في الترسانة المفضلة");
    }
    persistFavorites();
    renderAll();
    if (state.selected && state.selected.full_name === fullName) renderSheet(state.selected);
  }

  function openExternal(url) {
    haptic("light");
    const safe = safeUrl(url);
    if (safe === "#") return;
    if (tg && typeof tg.openLink === "function") tg.openLink(safe);
    else window.open(safe, "_blank", "noopener,noreferrer");
  }

  async function copyText(text, successMsg) {
    haptic("success");
    try {
      await navigator.clipboard.writeText(text);
      showToast(successMsg);
      return;
    } catch (_) {}
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try {
      document.execCommand("copy");
      showToast(successMsg);
    } catch (_) {
      showToast("تعذر النسخ التلقائي — انسخ الرابط يدوياً");
    }
    document.body.removeChild(ta);
  }

  function countForTrack(trackId) {
    if (trackId === "all") return state.items.length;
    if (trackId === "favorites") return state.items.filter((it) => state.favorites.has(it.full_name)).length;
    return state.items.filter((it) => (it.tracks || [it.track_id]).includes(trackId)).length;
  }

  function getFilteredItems() {
    const q = state.search.trim().toLowerCase();
    let list = state.items.filter((it) => {
      if (state.activeTrack === "favorites" && !state.favorites.has(it.full_name)) return false;
      if (
        state.activeTrack !== "all" &&
        state.activeTrack !== "favorites" &&
        !(it.tracks || [it.track_id]).includes(state.activeTrack)
      ) return false;
      if (state.onlyGems && it.gem_tier !== "hidden_gem") return false;
      if (state.onlyLegendary && it.gem_tier !== "legendary") return false;
      if (state.onlyGreen && it.risk_level !== "green") return false;
      if (state.onlyWindows && !it.has_windows_asset) return false;
      if (q) {
        const hay = [
          it.name,
          it.full_name,
          it.language,
          it.what_it_does,
          it.how_it_works,
          it.track_label,
          ...(it.topics || []),
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    list = [...list];
    if (state.sort === "score") {
      list.sort((a, b) => (b.score || 0) - (a.score || 0) || (b.stars || 0) - (a.stars || 0));
    } else if (state.sort === "recent") {
      list.sort((a, b) => String(b.updated_at || "").localeCompare(String(a.updated_at || "")));
    } else if (state.sort === "velocity") {
      list.sort((a, b) => (b.stars_per_day || 0) - (a.stars_per_day || 0) || (b.stars || 0) - (a.stars || 0));
    }
    return list;
  }

  function renderTrackChips() {
    const defs = [
      { id: "all", short: "الكل", icon: "◈" },
      { id: "favorites", short: "المفضلة", icon: "★" },
      ...state.tracks.map((t) => ({ id: t.id, short: t.short || t.label, icon: t.icon || "▸" })),
    ];

    els.trackChips.innerHTML = defs
      .map((d) => {
        const active = state.activeTrack === d.id ? "active" : "";
        const cnt = countForTrack(d.id);
        return `<button class="chip ${active}" data-track="${esc(d.id)}" type="button">${esc(d.icon)} ${esc(d.short)} <span class="chip-count">${cnt}</span></button>`;
      })
      .join("");

    els.trackChips.querySelectorAll(".chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        haptic("light");
        state.activeTrack = btn.getAttribute("data-track") || "all";
        renderAll();
      });
    });
  }

  function renderCards() {
    const list = getFilteredItems();
    els.totalBadge.textContent = String(list.length).padStart(2, "0");

    if (!list.length) {
      els.cardsGrid.innerHTML = "";
      els.emptyState.classList.remove("hidden");
      return;
    }
    els.emptyState.classList.add("hidden");

    els.cardsGrid.innerHTML = list
      .map((it) => {
        const isFav = state.favorites.has(it.full_name);
        const risk = it.risk_level || "yellow";
        const tier = it.gem_tier || "rising";
        const winTag = it.has_windows_asset ? `<span class="tag win">🪟 ويندوز${it.release_tag ? ` ${esc(it.release_tag)}` : ""}</span>` : "";
        const speedStr = it.stars_per_day ? `+${fmtNum(it.stars_per_day)}/d` : `MODE:${it.evaluator_mode === "gemini" ? "AI" : "STAT"}`;
        return `
          <article class="tool-card tier-${esc(tier)}" data-repo="${esc(it.full_name)}">
            <div class="card-top">
              <div class="card-title-wrap">
                <div class="card-title-line">
                  <span class="risk-led ${esc(risk)}"></span>
                  <h2 class="card-name">${esc(it.name)}</h2>
                </div>
                <span class="card-slug">${esc(it.full_name)}</span>
              </div>
              <div class="card-right">
                <span class="score-box" dir="ltr">${esc(Number(it.score || 0).toFixed(1))}</span>
                <button class="fav-btn ${isFav ? "is-fav" : ""}" data-fav="${esc(it.full_name)}" type="button" aria-label="مفضلة">${isFav ? "★" : "☆"}</button>
              </div>
            </div>
            <p class="card-desc">${esc(it.what_it_does || "—")}</p>
            <div class="card-tags">
              ${tierBadge(tier)}
              <span class="tag lang" dir="ltr">${esc(it.language || "—")}</span>
              <span class="tag risk-${esc(risk)}">${esc(riskLabel(risk))}</span>
              ${winTag}
            </div>
            <div class="card-stats" dir="ltr">
              <span class="card-stat-pair">
                <span>★ ${fmtNum(it.stars)}</span>
                ${it.forks ? `<span>⑂ ${fmtNum(it.forks)}</span>` : ""}
              </span>
              <span>${esc(speedStr)}</span>
            </div>
          </article>
        `;
      })
      .join("");

    els.cardsGrid.querySelectorAll(".tool-card").forEach((card) => {
      card.addEventListener("click", (e) => {
        if (e.target.closest("[data-fav]")) return;
        const repoName = card.getAttribute("data-repo");
        const found = state.items.find((x) => x.full_name === repoName);
        if (found) openSheet(found);
      });
    });

    els.cardsGrid.querySelectorAll("[data-fav]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const repoName = btn.getAttribute("data-fav");
        if (repoName) toggleFavorite(repoName);
      });
    });
  }

  function riskBlockClass(level) {
    if (level === "green") return "safe";
    if (level === "red") return "danger";
    return "warn";
  }

  function renderSheet(it) {
    const isFav = state.favorites.has(it.full_name);
    const counts = it.severity_counts || {};
    const statsLine = `C=${counts.CRITICAL || 0}  H=${counts.HIGH || 0}  M=${counts.MEDIUM || 0}  L=${counts.LOW || 0}  unsafe=${it.unsafe_blocks || 0}`;
    const hostsHtml = (it.external_hosts || []).length
      ? `<div><b>نطاقات خارجية:</b> ${(it.external_hosts || []).map((h) => `<span class="code-chip">${esc(h)}</span>`).join(" ")}</div>`
      : "";
    const envHtml = (it.env_keys || []).length
      ? `<div style="margin-top:6px"><b>مفاتيح مذكورة:</b> ${(it.env_keys || []).map((k) => `<span class="code-chip">${esc(k)}</span>`).join(" ")}</div>`
      : "";
    const driverHtml = (it.driver_files || []).length
      ? `<div style="margin-top:6px"><b>ملفات درايفر:</b> ${(it.driver_files || []).map((d) => `<span class="code-chip">${esc(d)}</span>`).join(" ")}</div>`
      : "";
    const binHtml = (it.committed_binaries || []).length
      ? `<div style="margin-top:6px"><b>ملفات تنفيذية داخل السورس:</b> ${(it.committed_binaries || []).map((b) => `<span class="code-chip">${esc(b)}</span>`).join(" ")}</div>`
      : "";
    const findingsHtml = (it.findings || []).length
      ? it.findings
          .map(
            (f) => `
          <div class="finding-row">
            <span class="finding-sev sev-${esc(f.severity)}">${esc(f.severity)}</span>
            <strong>${esc(f.title)}</strong>
            <div style="margin-top:4px"><span class="code-chip">${esc(f.file)}</span></div>
          </div>`
          )
          .join("")
      : `<p style="margin:6px 0 0">لا توجد إشارات مشبوهة مسجلة في الملفات المفحوصة.</p>`;

    const issuesHtml = (it.bug_issues || []).length
      ? `<div style="margin-top:8px"><b>أبرز Issues الأخطاء:</b><ul style="margin:4px 0 0;padding-right:18px">${it.bug_issues
          .map((x) => `<li>${esc(x)}</li>`)
          .join("")}</ul></div>`
      : "";

    els.sheetContent.innerHTML = `
      <div class="sheet-hero">
        <div style="min-width:0">
          <h2>${esc(it.name)}</h2>
          <span class="card-slug" style="font-size:11.5px">${esc(it.full_name)}</span>
          <div class="sheet-tier-line">
            ${tierBadge(it.gem_tier)}
            <span class="tag risk-${esc(it.risk_level)}">${esc(riskLabel(it.risk_level))}</span>
            <span class="tag">${esc(it.track_label || "")}</span>
          </div>
        </div>
        <button class="sheet-close" id="closeSheetBtn" type="button" aria-label="إغلاق">ESC</button>
      </div>

      <div class="metrics-grid">
        <div class="metric-box"><span class="metric-label">التقييم</span><span class="metric-val">${esc(Number(it.score || 0).toFixed(1))}/10</span></div>
        <div class="metric-box"><span class="metric-label">النجوم</span><span class="metric-val">${fmtExact(it.stars)}</span></div>
        <div class="metric-box"><span class="metric-label">السرعة</span><span class="metric-val">${it.stars_per_day ? `+${fmtNum(it.stars_per_day)}/d` : "—"}</span></div>
        <div class="metric-box"><span class="metric-label">اللغة</span><span class="metric-val">${esc(it.language || "—")}</span></div>
        <div class="metric-box"><span class="metric-label">الرخصة</span><span class="metric-val">${esc(it.license || "—")}</span></div>
        <div class="metric-box"><span class="metric-label">ويندوز</span><span class="metric-val">${it.has_windows_asset ? esc(it.release_tag || "READY") : "SOURCE"}</span></div>
      </div>

      <div class="info-block">
        <h3>// الفكرة</h3>
        <p>${esc(it.what_it_does || "—")}</p>
      </div>

      <div class="info-block">
        <h3>// كيف تشتغل</h3>
        <p>${esc(it.how_it_works || "—")}</p>
      </div>

      ${it.run_hint ? `<div class="info-block"><h3>// التجربة والتشغيل</h3><p>${esc(it.run_hint)}</p></div>` : ""}

      <div class="info-block ${riskBlockClass(it.risk_level)}">
        <h3>// فحص الأمان (${esc(riskLabel(it.risk_level))})</h3>
        <p>${esc(it.security_summary || "—")}</p>
      </div>

      <div class="info-block">
        <h3>// الطرف الثالث والاعتماديات</h3>
        <p>${esc(it.third_party_deps || "—")}</p>
      </div>

      <div class="info-block">
        <h3>// النضج والأخطاء</h3>
        <p>${esc(it.bugs_and_maturity || "—")}</p>
      </div>

      ${it.watch_out ? `<div class="info-block warn"><h3>// تحذير تشغيلي</h3><p>${esc(it.watch_out)}</p></div>` : ""}

      <details class="audit-accordion">
        <summary>
          <span>[ 🔎 أدلة فحص الكود الثابت ]</span>
          <span class="code-chip" style="margin:0">${(it.files_scanned || []).length ? `${esc((it.files_scanned || []).length)} FILE` : "LEGACY"}</span>
        </summary>
        <div class="accordion-body">
          ${(it.files_scanned || []).length
            ? `<div style="margin-top:8px"><span class="code-chip">${esc(statsLine)}</span></div>
               ${it.files_scanned_note ? `<p style="margin:6px 0">${esc(it.files_scanned_note)}</p>` : ""}
               ${hostsHtml}
               ${envHtml}
               ${driverHtml}
               ${binHtml}
               ${findingsHtml}
               ${issuesHtml}`
            : `<p style="margin:8px 0 0">استُرجعت من أرشيف سابق قبل حفظ أدلة الملفات الكاملة. أعد فحصها بالأمر <code>audit ${esc(it.full_name)}</code> لإظهار جميع إشارات <code>file:line</code>.</p>`
          }
          <p style="margin:10px 0 0;font-size:11px;opacity:0.75">الفحص الثابت يكشف الإشارات المشبوهة ولا يغني عن التشغيل في Sandbox.</p>
        </div>
      </details>
    `;

    const releaseBtnLabel = it.release_tag ? `📦 تحميل (${it.release_tag})` : "📦 الإصدارات";
    els.sheetActions.innerHTML = `
      <button class="act-btn primary" id="openGithubBtn" type="button">↗ فتح في GitHub</button>
      <button class="act-btn copy" id="copyAntigravityBtn" type="button">📋 نسخ لـ Antigravity</button>
      <button class="act-btn" id="openReleaseBtn" type="button">${esc(releaseBtnLabel)}</button>
      <button class="act-btn" id="toggleFavSheetBtn" type="button">${isFav ? "★ محفوظة بالمفضلة" : "☆ حفظ بالمفضلة"}</button>
    `;

    document.getElementById("closeSheetBtn").addEventListener("click", closeSheet);
    document.getElementById("openGithubBtn").addEventListener("click", () => openExternal(it.url));
    document.getElementById("copyAntigravityBtn").addEventListener("click", () =>
      copyText(it.url, "✓ نُسخ الرابط — جاهز للصق في Antigravity")
    );
    document.getElementById("openReleaseBtn").addEventListener("click", () => openExternal(it.release_url || it.url));
    document.getElementById("toggleFavSheetBtn").addEventListener("click", () => toggleFavorite(it.full_name));
  }

  function openSheet(it) {
    haptic("light");
    state.selected = it;
    renderSheet(it);
    els.sheetBackdrop.classList.remove("hidden");
    els.detailSheet.classList.remove("hidden");
    document.body.classList.add("sheet-open");
    els.sheetContent.scrollTop = 0;
  }

  function closeSheet() {
    state.selected = null;
    els.sheetBackdrop.classList.add("hidden");
    els.detailSheet.classList.add("hidden");
    document.body.classList.remove("sheet-open");
  }

  function renderAll() {
    renderTrackChips();
    renderCards();
  }

  function bindEvents() {
    els.searchInput.addEventListener("input", () => {
      state.search = els.searchInput.value;
      els.clearSearch.classList.toggle("hidden", !state.search);
      renderCards();
    });

    els.clearSearch.addEventListener("click", () => {
      state.search = "";
      els.searchInput.value = "";
      els.clearSearch.classList.add("hidden");
      renderCards();
    });

    document.querySelectorAll("[data-sort]").forEach((btn) => {
      btn.addEventListener("click", () => {
        haptic("light");
        state.sort = btn.getAttribute("data-sort") || "score";
        document.querySelectorAll("[data-sort]").forEach((b) => b.classList.toggle("active", b === btn));
        renderCards();
      });
    });

    els.filterGems.addEventListener("click", () => {
      haptic("light");
      state.onlyGems = !state.onlyGems;
      if (state.onlyGems) {
        state.onlyLegendary = false;
        els.filterLegendary.classList.remove("active");
      }
      els.filterGems.classList.toggle("active", state.onlyGems);
      renderCards();
    });

    els.filterLegendary.addEventListener("click", () => {
      haptic("light");
      state.onlyLegendary = !state.onlyLegendary;
      if (state.onlyLegendary) {
        state.onlyGems = false;
        els.filterGems.classList.remove("active");
      }
      els.filterLegendary.classList.toggle("active", state.onlyLegendary);
      renderCards();
    });

    els.filterGreen.addEventListener("click", () => {
      haptic("light");
      state.onlyGreen = !state.onlyGreen;
      els.filterGreen.classList.toggle("active", state.onlyGreen);
      renderCards();
    });

    els.filterWindows.addEventListener("click", () => {
      haptic("light");
      state.onlyWindows = !state.onlyWindows;
      els.filterWindows.classList.toggle("active", state.onlyWindows);
      renderCards();
    });

    els.resetFiltersBtn.addEventListener("click", () => {
      state.activeTrack = "all";
      state.search = "";
      state.onlyGems = false;
      state.onlyLegendary = false;
      state.onlyGreen = false;
      state.onlyWindows = false;
      els.searchInput.value = "";
      els.clearSearch.classList.add("hidden");
      els.filterGems.classList.remove("active");
      els.filterLegendary.classList.remove("active");
      els.filterGreen.classList.remove("active");
      els.filterWindows.classList.remove("active");
      renderAll();
    });

    els.sheetBackdrop.addEventListener("click", closeSheet);
    els.sheetHandle.addEventListener("click", closeSheet);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.selected) closeSheet();
    });
  }

  async function init() {
    loadFavorites();
    bindEvents();
    try {
      const resp = await fetch(`./catalog.json?v=${Date.now()}`, { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      state.items = Array.isArray(data.items) ? data.items : [];
      state.tracks = Array.isArray(data.tracks) ? data.tracks : [];
      state.items.forEach((it) => {
        if (it.feedback === "like") state.favorites.add(it.full_name);
      });

      const updatedDate = data.updated_at ? String(data.updated_at).slice(0, 10) : "--";
      const gemCount = state.items.filter((x) => x.gem_tier === "hidden_gem").length;
      const legCount = state.items.filter((x) => x.gem_tier === "legendary").length;
      els.syncStamp.textContent = `SYNC: ${updatedDate}`;
      els.brandTitle.textContent = data.agent_name || "مختبر الفاروق";
      els.headerMeta.textContent = `${state.items.length} هدف • ${legCount} أسطوري • ${gemCount} مدفون`;
      renderAll();
    } catch (_) {
      els.headerMeta.textContent = "خطأ في تحميل catalog.json";
      els.emptyState.classList.remove("hidden");
      document.getElementById("emptyTitle").textContent = "تعذر الاتصال بالأرشيف";
      document.getElementById("emptyDesc").textContent = "شغّل الأمر: python -m alfarouk_agent export-catalog";
    }
  }

  init();
})();
