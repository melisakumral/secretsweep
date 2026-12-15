// app.js: router, data loading and page rendering for the dashboard.
(function () {
  "use strict";

  const H = window.Heat;
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ESC[c]);
  const SEVS = ["critical", "high", "medium", "low"];
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");

  // The token arrives once in the URL and is kept for the tab session.
  const params = new URLSearchParams(location.search);
  const token = params.get("token") || sessionStorage.getItem("secretsweep-token") || "";
  if (params.get("token")) sessionStorage.setItem("secretsweep-token", token);

  let state = null;
  let files = {};
  const ui = { sev: new Set(SEVS), rule: "", q: "", showAll: false, fileQ: "" };

  // ---------- theme ----------
  const root = document.documentElement;
  function setTheme(t) {
    root.dataset.theme = t;
    localStorage.setItem("secretsweep-theme", t);
    $("#theme use").setAttribute("href", t === "dark" ? "#i-sun" : "#i-moon");
  }
  setTheme(localStorage.getItem("secretsweep-theme") || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
  const cssVar = (n) => getComputedStyle(root).getPropertyValue(n).trim();

  // ---------- data ----------
  async function api(path, opts) {
    const res = await fetch(path, Object.assign({ headers: { "X-Secretsweep-Token": token } }, opts || {}));
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.error || res.status + " " + res.statusText);
    }
    return res.json();
  }

  async function load() {
    try {
      state = await api("/api/state");
      files = {};
      chrome();
      render();
    } catch (e) {
      $("#view").innerHTML = emptyState("Cannot load the scan", esc(e.message) + ". Open the URL printed by <code>secretsweep serve</code>; it carries the access token.", "lock");
    }
  }

  async function file(path) {
    if (!files[path]) files[path] = await api("/api/file?path=" + encodeURIComponent(path));
    return files[path];
  }

  // ---------- helpers ----------
  function ago(ts) {
    const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return Math.floor(s / 86400) + "d ago";
  }
  function when(ts) {
    const d = new Date(ts);
    return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short" }) + " " + d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  }
  const sevTag = (s) => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
  const fileHref = (p, line) => "#/file/" + encodeURIComponent(p) + (line ? "/L" + line : "");
  const isOpen = (f) => !f.suppressed && !f.baselined;

  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.remove("show"), 2600);
  }

  // Inline style attributes are blocked by the CSP, so sizes and colours
  // travel as data attributes and are applied through the CSSOM.
  function applyStyles(scope) {
    $$("[data-w]", scope).forEach((el) => {
      const w = el.dataset.w + "%";
      if (H.reduced) el.style.width = w;
      else requestAnimationFrame(() => (el.style.width = w));
    });
    $$("[data-hc]", scope).forEach((el) => el.style.setProperty("--hc", H.color(+el.dataset.hc)));
    $$("[data-delay]", scope).forEach((el) => (el.style.animationDelay = el.dataset.delay + "ms"));
  }

  function emptyState(title, text, kind) {
    const art = kind === "lock"
      ? `<rect x="50" y="52" width="50" height="40" rx="6" class="e-shield"/><path d="M60 52v-10a15 15 0 0 1 30 0v10" class="e-check"/>`
      : `<path d="M75 14l34 12v24c0 22-14 38-34 44-20-6-34-22-34-44V26z" class="e-shield"/><path d="M60 54l10 10 20-22" class="e-check"/>`;
    return `<div class="empty"><svg viewBox="0 0 150 120" aria-hidden="true">
      <path d="M10 104h130M22 112h106" class="e-line"/><path d="M8 30h22M120 40h22M14 70h16M122 78h18" class="e-line"/>${art}</svg>
      <h3>${title}</h3><p>${text}</p></div>`;
  }

  // ---------- chrome ----------
  function chrome() {
    const s = state.summary;
    const nav = $("#nav-open");
    nav.textContent = s.open;
    nav.classList.toggle("zero", s.open === 0);
    $("#project-chip").textContent = state.project || "-";
    const scanned = state.scanned_at && !state.scanned_at.startsWith("0001");
    $("#scanned-chip").textContent = scanned ? "scanned " + ago(state.scanned_at) : "not scanned";
    $("#demo-chip").hidden = !state.demo;
  }

  // ---------- routing ----------
  function route() {
    const parts = location.hash.replace(/^#\/?/, "").split("/");
    const page = PAGES[parts[0]] ? parts[0] : "overview";
    const arg = parts[1] ? decodeURIComponent(parts[1]) : "";
    const line = parts[2] && parts[2][0] === "L" ? parseInt(parts[2].slice(1), 10) : 0;
    return { page, arg, line };
  }

  let renderSeq = 0;
  function render() {
    if (!state) return;
    H.stopAll();
    const seq = ++renderSeq;
    const r = route();
    const p = PAGES[r.page];
    $$(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === r.page));
    $("#page-title").textContent = p.title;
    $("#page-sub").textContent = p.sub();
    document.title = p.title + " - secretsweep";
    Promise.resolve(p.render(r)).then((html) => {
      if (html == null || seq !== renderSeq) return;
      const view = $("#view");
      view.classList.remove("view");
      void view.offsetWidth;
      view.classList.add("view");
      view.innerHTML = html;
      applyStyles(view);
      if (p.after) p.after(r, view);
    });
  }

  // ---------- overview ----------
  function ribbonRows() {
    const byFile = {};
    state.findings.forEach((f) => (byFile[f.file] = byFile[f.file] || []).push(f));
    const rows = state.files.map((f) => {
      const fs = byFile[f.path] || [];
      return {
        path: f.path, open: f.open, spark: f.spark || [],
        maxSev: H.rank(f.max), heat: Math.max(0, ...(f.spark || [0])),
        dots: fs.map((x) => ({ pos: Math.min(1, Math.max(0, (x.line - 0.5) / Math.max(1, f.lines))), sev: x.severity, dim: !isOpen(x) })),
      };
    });
    rows.sort((a, b) => b.open - a.open || b.maxSev - a.maxSev || b.dots.length - a.dots.length || b.heat - a.heat);
    return rows.slice(0, 9);
  }

  function ring(parts, size, label, sub) {
    const total = parts.reduce((a, p) => a + p.v, 0);
    const c0 = size / 2, r = size / 2 - 12, c = 2 * Math.PI * r;
    let off = 0;
    const arcs = parts.filter((p) => p.v > 0).map((p) => {
      const len = (p.v / total) * c;
      const s = `<circle cx="${c0}" cy="${c0}" r="${r}" fill="none" stroke="${p.color}" stroke-width="12" stroke-dasharray="${Math.max(0, len - 2)} ${c - len + 2}" stroke-dashoffset="${-off}" transform="rotate(-90 ${c0} ${c0})"/>`;
      off += len;
      return s;
    }).join("");
    return `<svg class="donut" viewBox="0 0 ${size} ${size}" role="img" aria-label="${esc(label)} ${esc(sub)}">
      <circle cx="${c0}" cy="${c0}" r="${r}" fill="none" stroke="currentColor" stroke-opacity=".08" stroke-width="12"/>${arcs}
      <text x="50%" y="49%" text-anchor="middle" font-size="28" font-weight="700">${esc(label)}</text>
      <text x="50%" y="63%" text-anchor="middle" font-size="10" opacity=".6">${esc(sub)}</text></svg>`;
  }

  const overview = {
    title: "Overview",
    sub: () => `${fmt(state.summary.files)} files, ${fmt(state.summary.lines)} lines swept for keys, tokens and random-looking values`,
    render() {
      const s = state.summary, by = s.by_severity || {};
      const hist = state.history;
      const prev = hist.length > 1 ? hist[hist.length - 2] : null;
      const last = hist[hist.length - 1];
      const delta = prev ? s.open - prev.open : 0;
      const skipped = Object.values(state.skipped || {}).reduce((a, b) => a + b, 0);
      const ruleHits = state.rules.filter((r) => r.hits > 0).sort((a, b) => b.hits - a.hits || H.rank(b.severity) - H.rank(a.severity)).slice(0, 6);
      const maxHits = Math.max(1, ...ruleHits.map((r) => r.hits));
      const hot = state.files.filter((f) => f.open > 0).sort((a, b) => H.rank(b.max) - H.rank(a.max) || b.open - a.open).slice(0, 6);
      const deltaText = !prev ? "first scan" : delta > 0 ? `+${delta} since last scan` : delta < 0 ? `${delta} since last scan` : "unchanged since last scan";
      return `
      <div class="grid g-kpi">
        <div class="card kpi ${s.open ? "alert" : "ok"}"><h2>Open findings</h2>
          <div class="val">${fmt(s.open)}</div>
          <div class="foot">${deltaText}</div>
          <canvas class="mini" data-area="open"></canvas></div>
        <div class="card kpi"><h2>Critical</h2>
          <div class="val c-critical">${fmt(by.critical)}<small>/ ${fmt(by.high)} high</small></div>
          <div class="foot">${fmt(by.medium)} medium, ${fmt(by.low)} low</div>
          <canvas class="mini" data-bars="sev"></canvas></div>
        <div class="card kpi"><h2>Files swept</h2>
          <div class="val">${fmt(s.files)}</div>
          <div class="foot">${fmt(s.lines)} lines, ${fmt(skipped)} skipped, ${last ? last.duration_ms : 0}ms</div>
          <canvas class="mini" data-area="files"></canvas></div>
        <div class="card kpi"><h2>Examples filtered</h2>
          <div class="val">${fmt(s.suppressed)}<small>+ ${fmt(s.baselined)} baselined</small></div>
          <div class="foot">doc keys, placeholders, env refs</div>
          <canvas class="mini" data-area="supp"></canvas></div>
      </div>

      <div class="card sweep-card mt">
        <h2>Entropy sweep <span class="h-note">each lane is a file, line 1 to the end; findings glow where they sit</span></h2>
        <div class="sweep-wrap"><canvas class="sweep-canvas" id="sweep"></canvas></div>
        <div class="legend"><span class="ramp"></span><span>entropy</span>
          ${SEVS.map((v) => `<span><i class="dot ${v}"></i>${v}</span>`).join("")}<span>faded = suppressed example</span></div>
      </div>

      <div class="grid g-3 mt">
        <div class="card"><h2>By severity</h2>
          <div class="donut-row">${ring(SEVS.map((v) => ({ v: by[v] || 0, color: H.sev(v) })), 150, fmt(s.open), "open")}
          <ul class="sev-list">${SEVS.map((v) => `<li>${sevTag(v)}<span class="bar c-${v}"><i data-w="${s.open ? ((by[v] || 0) / s.open) * 100 : 0}"></i></span><span class="num">${by[v] || 0}</span></li>`).join("")}</ul></div>
        </div>
        <div class="card"><h2>Top rules</h2>
          ${ruleHits.length ? `<ul class="sev-list rules-list">${ruleHits.map((r) => `<li><span class="mono rl" title="${esc(r.id + ": " + r.description)}">${esc(r.id)}</span><span class="bar c-${esc(r.severity)}"><i data-w="${(r.hits / maxHits) * 100}"></i></span><span class="num">${r.hits}</span></li>`).join("")}</ul>` : emptyState("No rule fired", "Nothing matched in the open findings.")}
        </div>
        <div class="card"><h2>Hot files <span class="h-note">heat profile</span></h2>
          ${hot.length ? `<ul class="rank">${hot.map((f) => `<li><a href="${esc(fileHref(f.path))}"><span class="path" title="${esc(f.path)}">${esc(f.path)}</span><canvas data-spark="${esc(f.path)}"></canvas><span class="badge c-${esc(f.max)}">${f.open}</span></a></li>`).join("")}</ul>` : emptyState("All clear", "No file has an open finding.")}
        </div>
      </div>`;
    },
    after(_, view) {
      H.ribbon($("#sweep", view), ribbonRows());
      const hist = state.history;
      const series = {
        open: [hist.map((h) => h.open), H.sev("critical")],
        files: [hist.map((h) => h.files), cssVar("--acid")],
        supp: [hist.map((h) => h.suppressed), H.sev("low")],
      };
      $$("canvas[data-area]", view).forEach((c) => H.area(c, series[c.dataset.area][0], series[c.dataset.area][1]));
      const by = state.summary.by_severity || {};
      $$("canvas[data-bars]", view).forEach((c) => H.bars(c, SEVS.map((v) => by[v] || 0), SEVS.map(H.sev)));
      sparks(view);
    },
  };

  function sparks(view) {
    const byPath = {};
    state.files.forEach((f) => (byPath[f.path] = f.spark));
    $$("canvas[data-spark]", view).forEach((c) => H.spark(c, byPath[c.dataset.spark] || []));
  }

  // ---------- findings ----------
  function filtered() {
    const q = ui.q.toLowerCase();
    return state.findings.filter((f) =>
      (ui.showAll || isOpen(f)) && ui.sev.has(f.severity) && (!ui.rule || f.rule === ui.rule) &&
      (!q || (f.file + " " + f.rule + " " + f.description + " " + f.fingerprint).toLowerCase().includes(q)));
  }

  function findingRows() {
    const list = filtered();
    if (!list.length) {
      return state.summary.open === 0 && !ui.showAll
        ? emptyState("No open findings", "Nothing left to rotate. Turn on <em>show suppressed</em> to review filtered examples.")
        : emptyState("Nothing matches", "Change the severity, rule or search filters.");
    }
    return `<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Value</th><th>Entropy</th><th>Fingerprint</th></tr></thead><tbody>
      ${list.map((f, i) => `<tr class="${isOpen(f) ? "" : "dim"}" data-href="${esc(fileHref(f.file, f.line))}" data-delay="${Math.min(i, 30) * 18}">
        <td>${sevTag(f.severity)}</td>
        <td><span class="mono">${esc(f.rule)}</span>${f.note ? `<span class="tag">${esc(f.note)}</span>` : ""}
          ${f.suppressed ? `<div class="reason">suppressed: ${esc(f.suppressed)}</div>` : f.baselined ? `<div class="reason">in baseline</div>` : `<div class="reason">${esc(f.description)}</div>`}</td>
        <td class="loc">${esc(f.file)}<span>:${f.line}:${f.column}</span></td>
        <td><code>${esc(f.value)}</code></td>
        <td><div class="ent"><span class="bar"><i data-w="${Math.min(100, (f.entropy / 6) * 100)}" data-hc="${f.entropy}"></i></span>${f.entropy.toFixed(2)}</div></td>
        <td class="fp">${esc(f.fingerprint.slice(0, 12))}</td></tr>`).join("")}
      </tbody></table>`;
  }

  const findings = {
    title: "Findings",
    sub: () => `${state.summary.open} open, ${state.summary.suppressed} suppressed as examples, ${state.summary.baselined} accepted in the baseline`,
    render() {
      const counts = {};
      state.findings.forEach((f) => { if (ui.showAll || isOpen(f)) counts[f.severity] = (counts[f.severity] || 0) + 1; });
      const ruleIds = [...new Set(state.findings.map((f) => f.rule))].sort();
      return `
      <div class="toolbar">
        <div class="seg" id="sev-seg">${SEVS.map((v) => `<button type="button" class="c-${v} ${ui.sev.has(v) ? "on" : ""}" data-sev="${v}">${v}<b>${counts[v] || 0}</b></button>`).join("")}</div>
        <label class="field"><svg><use href="#i-rules"/></svg><select id="rule-sel" aria-label="Rule"><option value="">all rules</option>${ruleIds.map((r) => `<option ${r === ui.rule ? "selected" : ""}>${esc(r)}</option>`).join("")}</select></label>
        <label class="field"><svg><use href="#i-search"/></svg><input id="q" placeholder="filter by path, rule, fingerprint" value="${esc(ui.q)}" aria-label="Search"></label>
        <span class="spacer"></span>
        <label class="toggle"><input type="checkbox" id="show-all" ${ui.showAll ? "checked" : ""}> show suppressed and baselined</label>
      </div>
      <div class="card table-card" id="ftable">${findingRows()}</div>`;
    },
    after(_, view) {
      const refresh = () => {
        $("#ftable", view).innerHTML = findingRows();
        applyStyles(view);
      };
      $$("#sev-seg button", view).forEach((b) => b.addEventListener("click", () => {
        const v = b.dataset.sev;
        if (ui.sev.has(v)) ui.sev.delete(v);
        else ui.sev.add(v);
        b.classList.toggle("on");
        refresh();
      }));
      $("#rule-sel", view).addEventListener("change", (e) => { ui.rule = e.target.value; refresh(); });
      $("#q", view).addEventListener("input", (e) => { ui.q = e.target.value; refresh(); });
      $("#show-all", view).addEventListener("change", (e) => { ui.showAll = e.target.checked; render(); });
      $("#ftable", view).addEventListener("click", (e) => {
        const tr = e.target.closest("tr[data-href]");
        if (tr) location.hash = tr.dataset.href;
      });
    },
  };

  // ---------- file view ----------
  function fileList(active) {
    const q = ui.fileQ.toLowerCase();
    const list = state.files.filter((f) => !q || f.path.toLowerCase().includes(q))
      .sort((a, b) => H.rank(b.max) - H.rank(a.max) || b.open - a.open || a.path.localeCompare(b.path));
    return list.map((f) => `<li><a href="${esc(fileHref(f.path))}" class="${f.path === active ? "on" : ""}">
      <span class="p" title="${esc(f.path)}">${esc(f.path)}</span>
      ${f.open ? `<span class="badge c-${esc(f.max)}">${f.open}</span>` : f.suppressed ? `<span class="badge">${f.suppressed}</span>` : "<span></span>"}
      <canvas data-spark="${esc(f.path)}"></canvas></a></li>`).join("");
  }

  function noteFor(f) {
    const bits = [`<b>${esc(f.severity)}</b> ${esc(f.rule)}`, `col ${f.column}`, `<code>${esc(f.value)}</code>`, `entropy ${f.entropy.toFixed(2)}`];
    if (f.suppressed) bits.push("suppressed: " + esc(f.suppressed));
    if (f.baselined) bits.push("baselined");
    if (f.note) bits.push(esc(f.note));
    return `<div class="note c-${esc(f.severity)}">${bits.join(" &middot; ")}</div>`;
  }

  const fileView = {
    title: "File view",
    sub: () => "Entropy along every line of a file; findings glow on the strip and in the gutter",
    async render(r) {
      if (!state.files.length) return emptyState("No files scanned", "Point <code>secretsweep serve</code> at a directory.");
      let path = r.arg;
      if (!path || !state.files.some((f) => f.path === path)) {
        path = state.files.slice().sort((a, b) => H.rank(b.max) - H.rank(a.max) || b.open - a.open)[0].path;
      }
      let d;
      try {
        d = await file(path);
      } catch (e) {
        return emptyState("Cannot open file", esc(e.message));
      }
      if (route().page !== "file") return null;
      fileView.current = d;
      const byLine = {};
      d.findings.forEach((f) => (byLine[f.line] = byLine[f.line] || []).push(f));
      const open = d.findings.filter(isOpen);
      const code = d.lines.map((text, i) => {
        const n = i + 1, hits = byLine[n];
        const h = d.heat[i] || 0;
        const top = hits ? hits.slice().sort((a, b) => H.rank(b.severity) - H.rank(a.severity))[0] : null;
        const cls = top ? ` hit c-${esc(top.severity)}${isOpen(top) ? "" : " soft"}` : "";
        return `<div class="ln${cls}" id="L${n}"><span class="n">${n}</span><span class="h"><i data-w="${Math.min(100, (h / 6) * 100)}" data-hc="${h}"></i></span><span class="t">${esc(text) || " "}</span>${hits ? hits.map(noteFor).join("") : ""}</div>`;
      }).join("");
      const worst = open.slice().sort((a, b) => H.rank(b.severity) - H.rank(a.severity))[0];
      return `<div class="fv">
        <div class="card flist"><label class="field"><svg><use href="#i-search"/></svg><input id="fq" placeholder="filter files" value="${esc(ui.fileQ)}" aria-label="Filter files"></label>
          <ul id="flist">${fileList(path)}</ul></div>
        <div class="card">
          <div class="fhead"><h2>${esc(path)}</h2>${worst ? sevTag(worst.severity) : ""}<span class="meta">${d.lines.length} lines &middot; ${open.length} open &middot; ${d.findings.length - open.length} suppressed</span></div>
          <div class="strip-wrap"><canvas class="strip-canvas" id="strip" title="click to jump to a line"></canvas>
            <div class="strip-axis"><span>line 1</span><span id="strip-at">hover the strip to read a line</span><span>line ${d.lines.length}</span></div></div>
          <div class="code" id="code">${code}${d.truncated ? `<div class="note">file truncated for display</div>` : ""}</div>
        </div></div>`;
    },
    after(r, view) {
      const d = fileView.current;
      const canvas = $("#strip", view);
      H.strip(canvas, d.heat, d.findings, {});
      sparks(view);
      const at = $("#strip-at", view);
      const lineAt = (e) => {
        const b = canvas.getBoundingClientRect();
        return Math.max(1, Math.min(d.lines.length, Math.ceil(((e.clientX - b.left) / b.width) * d.lines.length)));
      };
      canvas.addEventListener("mousemove", (e) => {
        const n = lineAt(e);
        at.textContent = `line ${n} · entropy ${(d.heat[n - 1] || 0).toFixed(2)}`;
      });
      canvas.addEventListener("click", (e) => jump(view, lineAt(e)));
      $("#fq", view).addEventListener("input", (e) => {
        ui.fileQ = e.target.value;
        $("#flist", view).innerHTML = fileList(d.path);
        sparks(view);
      });
      if (r.line) jump(view, r.line);
    },
  };

  function jump(view, n) {
    const el = $("#L" + n, view);
    const box = $("#code", view);
    if (!el || !box) return;
    box.scrollTop = el.offsetTop - box.clientHeight / 3;
    el.classList.remove("flash");
    void el.offsetWidth;
    el.classList.add("flash");
  }

  // ---------- rules ----------
  const rulesPage = {
    title: "Rules",
    sub: () => `${state.rules.length} detectors: provider key formats, assignment patterns and entropy analysis`,
    render() {
      const list = state.rules.slice().sort((a, b) => b.hits - a.hits || b.suppressed - a.suppressed || H.rank(b.severity) - H.rank(a.severity) || a.id.localeCompare(b.id));
      const max = Math.max(1, ...list.map((r) => r.hits));
      return `<div class="rules-grid">${list.map((r, i) => `
        <div class="card rule c-${esc(r.severity)} ${r.hits || r.suppressed ? "" : "idle"}" data-delay="${i * 25}">
          <div class="rule-top"><span class="rid">${esc(r.id)}</span>${sevTag(r.severity)}</div>
          <p>${esc(r.description)}</p>
          <div class="hits"><b>${r.hits}</b><span>open</span><span>&middot; ${r.suppressed} filtered</span></div>
          <div class="bar mt c-${esc(r.severity)}"><i data-w="${(r.hits / max) * 100}"></i></div>
          <pre>${esc(r.pattern)}</pre>
        </div>`).join("")}</div>`;
    },
  };

  // ---------- history ----------
  function historyChart(hist) {
    const W = 1000, HH = 260, L = 38, R = 12, T = 16, B = 34;
    const max = Math.max(1, ...hist.map((h) => h.open + h.suppressed));
    const step = (W - L - R) / Math.max(1, hist.length);
    const bw = Math.min(64, step * 0.56);
    const y = (v) => HH - B - (v / max) * (HH - T - B);
    const acid = cssVar("--acid");
    let grid = "";
    for (let k = 0; k <= 4; k++) {
      const v = Math.round((max * k) / 4), yy = y(v);
      grid += `<line x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}" stroke="currentColor" stroke-opacity=".08"/><text x="${L - 8}" y="${yy + 3}" text-anchor="end">${v}</text>`;
    }
    const bars = hist.map((h, i) => {
      const x = L + i * step + (step - bw) / 2;
      let acc = 0;
      const segs = SEVS.slice().reverse().map((s) => {
        const v = (h.by_severity || {})[s] || 0;
        if (!v) return "";
        const y0 = y(acc), y1 = y(acc + v);
        acc += v;
        return `<rect x="${x}" y="${y1}" width="${bw}" height="${Math.max(0, y0 - y1 - 1)}" rx="3" fill="${H.sev(s)}" opacity=".9"/>`;
      }).join("");
      const supp = h.suppressed ? `<rect x="${x}" y="${y(acc + h.suppressed)}" width="${bw}" height="${Math.max(0, y(acc) - y(acc + h.suppressed) - 1)}" rx="3" fill="none" stroke="currentColor" stroke-opacity=".4" stroke-dasharray="3 3"/>` : "";
      const day = when(h.at).split(" ").slice(0, 2).join(" ");
      return `${segs}${supp}<text x="${x + bw / 2}" y="${HH - B + 16}" text-anchor="middle">#${h.id}</text><text x="${x + bw / 2}" y="${HH - B + 28}" text-anchor="middle" opacity=".7">${esc(day)}</text>`;
    }).join("");
    const cx = (i) => L + i * step + step / 2;
    const line = hist.length > 1
      ? `<polyline points="${hist.map((h, i) => `${cx(i)},${y(h.open)}`).join(" ")}" fill="none" stroke="${acid}" stroke-width="2" stroke-linejoin="round"/>` +
        hist.map((h, i) => `<circle cx="${cx(i)}" cy="${y(h.open)}" r="4" fill="${acid}"/>`).join("")
      : "";
    return `<svg class="chart" viewBox="0 0 ${W} ${HH}" role="img" aria-label="Open findings per scan">${grid}${bars}${line}</svg>`;
  }

  const historyPage = {
    title: "History",
    sub: () => `${state.history.length} scans this session; new and fixed are counted by fingerprint`,
    render() {
      const hist = state.history;
      if (!hist.length) return emptyState("No scans yet", "History fills in as files change.");
      const totalNew = hist.slice(1).reduce((a, h) => a + h.new, 0);
      const totalFixed = hist.reduce((a, h) => a + h.fixed, 0);
      const rows = hist.slice().reverse().map((h, i) => {
        const sev = SEVS.filter((s) => (h.by_severity || {})[s]).map((s) => `<i class="dot ${s}"></i>${h.by_severity[s]}`).join(" ");
        return `<li data-delay="${i * 40}"><span class="lbl">${esc(h.label)}</span><span class="when">#${h.id} &middot; ${esc(when(h.at))} &middot; ${esc(ago(h.at))}</span>
          <div class="stats"><span>${h.open} open</span>${h.new ? `<span class="plus">+${h.new} new</span>` : ""}${h.fixed ? `<span class="minus">-${h.fixed} fixed</span>` : ""}
          <span>${sev}</span><span>${h.files} files &middot; ${fmt(h.lines)} lines &middot; ${h.suppressed} suppressed &middot; ${h.duration_ms}ms</span></div></li>`;
      }).join("");
      return `
      <div class="card"><h2>Open findings per scan <span class="h-note">stacked by severity &middot; dashed = suppressed examples &middot; line = open total</span></h2>${historyChart(hist)}
        <div class="legend">${SEVS.map((v) => `<span><i class="dot ${v}"></i>${v}</span>`).join("")}<span class="plus">+${totalNew} introduced</span><span class="minus">-${totalFixed} fixed</span></div></div>
      <div class="card mt"><h2>Scans</h2><ul class="timeline">${rows}</ul></div>`;
    },
  };

  // ---------- about ----------
  const about = {
    title: "About",
    sub: () => "What secretsweep looks for, and what it never does",
    render() {
      const skipped = Object.entries(state.skipped || {}).map(([k, v]) => v + " " + k).join(", ") || "none";
      return `<div class="about">
        <div class="card"><h2>secretsweep</h2>
          <p class="lede">Developers sometimes leave a password or an API key in the code and push it. Bots that watch public pushes find such keys within minutes. secretsweep scans the tree before it is pushed and catches them.</p>
          <p>Each line is checked against ${state.rules.length - 1} rules for known credential formats (cloud keys, access tokens, webhooks, private keys, passwords in URLs) and by entropy analysis, which flags random-looking values assigned to a name. Documentation keys, placeholders and environment references are recognised and filtered out; test fixtures are ranked one level lower.</p>
          <h3 class="mt">Privacy</h3>
          <ul>
            <li>No network access: the scanner reads files and nothing else.</li>
            <li>The dashboard listens on 127.0.0.1; other addresses need <code>-allow-remote</code>.</li>
            <li>Every API call needs the access token, compared in constant time.</li>
            <li>Values are redacted before they leave the process; private key bodies are never shown.</li>
            <li>The baseline stores SHA-256 fingerprints, never the values.</li>
          </ul></div>
        <div class="card"><h2>Commands</h2>
          <div class="cmd">
            <code>scan [path ...]</code><span>scan and report as table, json or markdown</span>
            <code>rules [-check text]</code><span>list rules or test a line</span>
            <code>baseline [path]</code><span>accept current findings by fingerprint</span>
            <code>serve [-demo] [path]</code><span>this dashboard with live rescans</span>
          </div>
          <h3 class="mt">Exit status</h3>
          <div class="kv"><code>0</code><span>no open findings at or above <code>-fail-on</code></span><code>1</code><span>open findings: block the commit or the CI job</span><code>2</code><span>usage or I/O error</span></div>
          <h3 class="mt">Keys</h3>
          <div class="kv"><code>1-6</code><span>switch page</span><code>/</code><span>focus search</span><code>r</code><span>rescan now</span><code>t</code><span>toggle theme</span></div>
          <h3 class="mt">This scan</h3>
          <div class="kv"><code>files</code><span>${fmt(state.summary.files)}</span><code>lines</code><span>${fmt(state.summary.lines)}</span><code>skipped</code><span>${esc(skipped)}</span></div>
        </div></div>`;
    },
  };

  const PAGES = { overview, findings, file: fileView, rules: rulesPage, history: historyPage, about };
  const ORDER = ["overview", "findings", "file", "rules", "history", "about"];

  // ---------- events ----------
  async function rescan() {
    const b = $("#rescan");
    b.classList.remove("spin");
    void b.offsetWidth;
    b.classList.add("spin");
    try {
      await api("/api/rescan", { method: "POST" });
    } catch (e) {
      toast("rescan failed: " + e.message);
    }
  }

  function live() {
    if (!window.EventSource || !token) return;
    const es = new EventSource("/api/events?token=" + encodeURIComponent(token));
    const el = $("#live");
    es.addEventListener("open", () => { el.className = "live on"; $("#live-text").textContent = "live"; });
    es.addEventListener("error", () => { el.className = "live off"; $("#live-text").textContent = "reconnecting"; });
    es.addEventListener("scan", async (e) => {
      const v = JSON.parse(e.data).version;
      if (state && v !== state.version) {
        const before = state.summary.open;
        await load();
        const diff = state.summary.open - before;
        toast(`rescanned: ${state.summary.open} open` + (diff ? ` (${diff > 0 ? "+" : ""}${diff})` : ""));
      }
    });
  }

  window.addEventListener("hashchange", render);
  let resizeTimer;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(render, 180);
  });
  $("#theme").addEventListener("click", () => { setTheme(root.dataset.theme === "dark" ? "light" : "dark"); render(); });
  $("#rescan").addEventListener("click", rescan);
  document.addEventListener("keydown", (e) => {
    if (e.target.closest("input, select, textarea") || e.metaKey || e.ctrlKey || e.altKey) return;
    const i = "123456".indexOf(e.key);
    if (i >= 0) location.hash = "#/" + ORDER[i];
    else if (e.key === "/") {
      const q = $("#q") || $("#fq");
      if (q) { e.preventDefault(); q.focus(); }
    } else if (e.key === "r") rescan();
    else if (e.key === "t") $("#theme").click();
  });
  setInterval(() => state && chrome(), 30000);

  load().then(live);
})();
