// heat.js: canvas drawing for the entropy heat strips, the overview sweep
// and the small charts. No dependencies.
(function () {
  "use strict";

  const H = {};
  H.reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const dark = () => document.documentElement.dataset.theme !== "light";

  const STOPS_DARK = [[0, [9, 20, 12]], [2.4, [16, 52, 26]], [3.4, [28, 150, 72]], [4.3, [184, 255, 60]], [5.3, [255, 244, 170]]];
  const STOPS_LIGHT = [[0, [228, 236, 221]], [2.4, [196, 226, 182]], [3.4, [96, 188, 92]], [4.3, [61, 138, 0]], [5.3, [28, 70, 0]]];

  // color maps an entropy value (bits per byte) onto the heat ramp.
  H.color = function (h, alpha) {
    const stops = dark() ? STOPS_DARK : STOPS_LIGHT;
    let c = stops[stops.length - 1][1];
    for (let i = 1; i < stops.length; i++) {
      if (h <= stops[i][0]) {
        const [h0, a] = stops[i - 1], [h1, b] = stops[i];
        const t = Math.max(0, Math.min(1, (h - h0) / (h1 - h0)));
        c = a.map((v, k) => Math.round(v + (b[k] - v) * t));
        break;
      }
    }
    return `rgba(${c[0]},${c[1]},${c[2]},${alpha == null ? 1 : alpha})`;
  };

  H.sev = function (s) {
    return css({ critical: "--crit", high: "--high", medium: "--med", low: "--low" }[s] || "--muted");
  };
  const RANK = { critical: 4, high: 3, medium: 2, low: 1 };
  H.rank = (s) => RANK[s] || 0;

  // setup sizes a canvas for the device pixel ratio and returns its context.
  H.setup = function (canvas) {
    const r = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const w = Math.max(1, Math.round(r.width)), h = Math.max(1, Math.round(r.height));
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, w, h };
  };

  // Animations are tracked so that a page change can stop them.
  const running = new Set();
  H.stopAll = function () {
    running.forEach((id) => cancelAnimationFrame(id.v));
    running.clear();
  };
  function loop(draw) {
    const handle = { v: 0 };
    running.add(handle);
    const start = performance.now();
    const step = (now) => {
      draw(now - start);
      handle.v = requestAnimationFrame(step);
    };
    handle.v = requestAnimationFrame(step);
    return handle;
  }

  function glowDot(ctx, x, y, r, color, strength) {
    const g = ctx.createRadialGradient(x, y, 0, x, y, r * 4);
    g.addColorStop(0, color);
    g.addColorStop(0.25, color.replace(/^#([0-9a-f]{6})$/i, (m, hex) => hexA(hex, 0.45)));
    g.addColorStop(1, "rgba(0,0,0,0)");
    ctx.globalAlpha = strength;
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.arc(x, y, r * 4, 0, Math.PI * 2);
    ctx.fill();
    ctx.globalAlpha = 1;
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = dark() ? "rgba(255,255,255,.85)" : "rgba(255,255,255,.9)";
    ctx.beginPath();
    ctx.arc(x, y, Math.max(1, r * 0.38), 0, Math.PI * 2);
    ctx.fill();
  }
  function hexA(hex, a) {
    const n = parseInt(hex, 16);
    return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
  }

  // spark draws a compact heat profile: one cell per value.
  H.spark = function (canvas, values) {
    const { ctx, w, h } = H.setup(canvas);
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = H.color(0, 1);
    ctx.fillRect(0, 0, w, h);
    if (!values || !values.length) return;
    const cw = w / values.length;
    values.forEach((v, i) => {
      ctx.fillStyle = H.color(v, 1);
      ctx.fillRect(Math.floor(i * cw), 0, Math.ceil(cw), h);
    });
  };

  // ribbon is the overview signature: one heat lane per file, findings as
  // glowing points, and a sweep beam passing over them.
  H.ribbon = function (canvas, rows) {
    const { ctx, w, h } = H.setup(canvas);
    const labelW = Math.min(230, Math.max(150, w * 0.2));
    const top = 18, bottom = 22;
    const n = Math.max(rows.length, 1);
    const laneH = (h - top - bottom) / n;
    const x0 = labelW + 14, x1 = w - 10, span = x1 - x0;
    const text = css("--text-2"), muted = css("--muted"), line = css("--line-2"), acid = css("--acid");

    function base() {
      ctx.clearRect(0, 0, w, h);
      ctx.font = "10.5px " + css("--mono");
      ctx.fillStyle = muted;
      ctx.textBaseline = "alphabetic";
      ctx.fillText("line 1", x0, 11);
      const end = "end of file";
      ctx.fillText(end, x1 - ctx.measureText(end).width, 11);
      rows.forEach((r, i) => {
        const y = top + i * laneH;
        const lh = Math.max(6, laneH - 9);
        ctx.fillStyle = r.open ? text : muted;
        ctx.font = "12px " + css("--mono");
        ctx.textBaseline = "middle";
        let label = r.path;
        while (ctx.measureText(label).width > labelW - 8 && label.length > 4) label = "…" + label.slice(2);
        ctx.fillText(label, 4, y + lh / 2);
        const cells = r.spark.length ? r.spark : [0];
        const cw = span / cells.length;
        cells.forEach((v, k) => {
          ctx.fillStyle = H.color(v, 1);
          ctx.fillRect(x0 + k * cw, y, Math.ceil(cw) + 0.5, lh);
        });
        ctx.strokeStyle = line;
        ctx.lineWidth = 1;
        ctx.strokeRect(x0 + 0.5, y + 0.5, span - 1, lh - 1);
      });
      ctx.fillStyle = muted;
      ctx.font = "10.5px " + css("--mono");
      ctx.textBaseline = "alphabetic";
      ctx.fillText("entropy per line, bits/byte: low → high", x0, h - 5);
    }

    function dots(beamX) {
      rows.forEach((r, i) => {
        const y = top + i * laneH + Math.max(6, laneH - 9) / 2;
        r.dots.forEach((d) => {
          const x = x0 + d.pos * span;
          let s = d.dim ? 0.35 : 0.9, rad = d.dim ? 2.6 : 3.6;
          if (beamX != null) {
            const dist = beamX - x;
            if (dist >= 0 && dist < 120) {
              const f = 1 - dist / 120;
              s = Math.min(1, s + f * 0.6);
              rad += f * 2.6;
            }
          }
          glowDot(ctx, x, y, rad, H.sev(d.sev), s);
        });
      });
    }

    function beam(x) {
      const g = ctx.createLinearGradient(x - 110, 0, x, 0);
      g.addColorStop(0, "rgba(0,0,0,0)");
      g.addColorStop(1, dark() ? "rgba(184,255,60,.20)" : "rgba(61,138,0,.16)");
      ctx.fillStyle = g;
      ctx.fillRect(x - 110, top - 4, 110, h - top - bottom + 4);
      ctx.fillStyle = acid;
      ctx.globalAlpha = 0.9;
      ctx.fillRect(x - 1, top - 6, 2, h - top - bottom + 8);
      ctx.globalAlpha = 1;
    }

    if (H.reduced) {
      base();
      dots(null);
      return;
    }
    const period = 5200;
    loop((t) => {
      const p = (t % period) / period;
      const x = x0 + p * (span + 140);
      base();
      if (x <= x1 + 2) beam(x);
      dots(x <= x1 + 120 ? x : null);
    });
  };

  // strip is the file view signature: one column per line, height and
  // colour by entropy, findings as glowing points above their line.
  H.strip = function (canvas, heat, findings, opts) {
    const { ctx, w, h } = H.setup(canvas);
    const n = Math.max(heat.length, 1);
    const padTop = 22, padBottom = 6;
    const baseY = h - padBottom;
    const maxH = baseY - padTop;
    const cols = Math.min(n, Math.floor(w / 2));
    const cw = w / cols;
    const bucket = [];
    for (let i = 0; i < cols; i++) bucket.push(0);
    heat.forEach((v, i) => {
      const b = Math.min(cols - 1, Math.floor((i * cols) / n));
      if (v > bucket[b]) bucket[b] = v;
    });
    const line = css("--line");
    const acid = css("--acid");
    const marks = (findings || []).map((f) => ({
      x: ((f.line - 0.5) / n) * w,
      sev: f.severity,
      dim: f.suppressed || f.baselined,
    }));

    function frame(reveal, t) {
      ctx.clearRect(0, 0, w, h);
      ctx.strokeStyle = line;
      ctx.lineWidth = 1;
      for (let k = 1; k <= 3; k++) {
        const y = baseY - (maxH * k) / 3;
        ctx.beginPath();
        ctx.moveTo(0, y + 0.5);
        ctx.lineTo(w, y + 0.5);
        ctx.stroke();
      }
      const limit = reveal * w;
      bucket.forEach((v, i) => {
        const x = i * cw;
        if (x > limit) return;
        const bh = Math.max(1.5, (Math.min(v, 6) / 6) * maxH);
        ctx.fillStyle = H.color(v, 1);
        ctx.fillRect(x, baseY - bh, Math.max(1, cw - 0.6), bh);
      });
      if (opts && opts.cursor != null) {
        const x = ((opts.cursor - 0.5) / n) * w;
        ctx.fillStyle = acid;
        ctx.globalAlpha = 0.5;
        ctx.fillRect(x - 0.5, padTop - 8, 1, maxH + 8);
        ctx.globalAlpha = 1;
      }
      marks.forEach((m, i) => {
        if (m.x > limit) return;
        const color = H.sev(m.sev);
        ctx.strokeStyle = color;
        ctx.globalAlpha = m.dim ? 0.25 : 0.55;
        ctx.setLineDash([2, 3]);
        ctx.beginPath();
        ctx.moveTo(m.x, 12);
        ctx.lineTo(m.x, baseY);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.globalAlpha = 1;
        const pulse = t == null ? 0 : (Math.sin(t / 380 + i) + 1) / 2;
        glowDot(ctx, m.x, 11, (m.dim ? 2.6 : 3.8) + pulse * 1.4, color, m.dim ? 0.35 : 0.85);
      });
    }

    if (H.reduced) {
      frame(1, null);
      return;
    }
    loop((t) => frame(Math.min(1, t / 900), t));
  };

  // area draws a small filled line chart.
  H.area = function (canvas, values, color) {
    const { ctx, w, h } = H.setup(canvas);
    ctx.clearRect(0, 0, w, h);
    if (!values.length) return;
    const max = Math.max(1, ...values);
    const pts = values.map((v, i) => [values.length === 1 ? w : (i / (values.length - 1)) * w, h - 3 - (v / max) * (h - 8)]);
    if (pts.length === 1) pts.unshift([0, pts[0][1]]);
    const g = ctx.createLinearGradient(0, 0, 0, h);
    g.addColorStop(0, color + "55");
    g.addColorStop(1, color + "00");
    ctx.beginPath();
    ctx.moveTo(pts[0][0], h);
    pts.forEach((p) => ctx.lineTo(p[0], p[1]));
    ctx.lineTo(pts[pts.length - 1][0], h);
    ctx.fillStyle = g;
    ctx.fill();
    ctx.beginPath();
    pts.forEach((p, i) => (i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1])));
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.8;
    ctx.stroke();
    const last = pts[pts.length - 1];
    glowDot(ctx, last[0] - 3, last[1], 2.6, color, 0.8);
  };

  // bars draws one bar per value with its own colour.
  H.bars = function (canvas, values, colors) {
    const { ctx, w, h } = H.setup(canvas);
    ctx.clearRect(0, 0, w, h);
    const max = Math.max(1, ...values);
    const bw = w / values.length;
    values.forEach((v, i) => {
      const bh = Math.max(2, (v / max) * (h - 4));
      ctx.fillStyle = colors[i];
      ctx.globalAlpha = v ? 0.9 : 0.25;
      ctx.fillRect(i * bw + bw * 0.18, h - bh, bw * 0.64, bh);
    });
    ctx.globalAlpha = 1;
  };

  window.Heat = H;
})();
