/* Agent Trail prototype dashboard. No build step, no external requests.
   Everything rendered from the trail is attacker-influenced text, so it is
   always escaped before it reaches the page. */
(() => {
  "use strict";

  const S = { overview: null, sessions: [], selected: null, events: [], callStatus: {}, approvals: [],
              tampered: new Set(), es: null, followNew: true };
  const $ = (id) => document.getElementById(id);

  // ---------------------------------------------------------------- helpers
  // The approver token arrives in the link's #fragment (never sent to the server in a URL),
  // is kept for this tab only, and goes in an Authorization header.
  const TOKEN_KEY = "agent-trail-approver";
  (function takeToken() {
    const m = location.hash.match(/token=([^&]+)/);
    if (m) { sessionStorage.setItem(TOKEN_KEY, decodeURIComponent(m[1])); history.replaceState(null, "", location.pathname); }
  })();
  const token = () => sessionStorage.getItem(TOKEN_KEY) || "";
  async function api(path, opts = {}) {
    const r = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", Authorization: `Bearer ${token()}` } });
    if (r.status === 401) { showLogin(); throw new Error("The approver token is missing or wrong"); }
    if (!r.ok) {
      let msg = `${r.status} ${r.statusText}`;
      try { msg = (await r.json()).detail || msg; } catch (_) { /* not json */ }
      throw new Error(msg);
    }
    return r.json();
  }
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const clip = (s, n) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
  const inr = (n) => Number(n).toLocaleString("en-IN");
  const time = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  let toastTimer;
  function toast(msg) {
    const t = $("toast"); t.textContent = msg; t.classList.add("on");
    clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("on"), 4200);
  }
  function throttle(fn, ms) {
    let t = null, again = false;
    return () => { if (t) { again = true; return; } fn(); t = setTimeout(() => { t = null; if (again) { again = false; fn(); } }, ms); };
  }

  const WORD = { allowed: "Allowed", blocked: "Stopped", pending: "Waiting", approved: "You allowed it", denied: "You blocked it", expired: "Not run" };
  const LAYER = { provenance: "Provenance", policy: "Policy", session: "Session", intent: "Intent", check: "Check", engine: "Engine" };
  const stamp = (status, land) => `<span class="stamp ${esc(status)}${land ? " land" : ""}" data-stamp>${esc(WORD[status] || status)}</span>`;

  const ORDER = ["payee", "command", "path", "name", "amount", "note"];
  const rank = (k) => (ORDER.indexOf(k) === -1 ? 50 : ORDER.indexOf(k));
  function fmtCall(tool, args) {
    const parts = Object.entries(args || {}).sort((a, b) => rank(a[0]) - rank(b[0])).map(([k, v]) => {
      const val = typeof v === "string" ? `"${clip(v, 90)}"` : JSON.stringify(v);
      return `${esc(k)}=<span class="v">${esc(val)}</span>`;
    });
    return `<span class="fn">${esc(tool)}</span>(${parts.join(", ")})`;
  }

  function highlight(snippet, value) {
    let html = esc(snippet);
    const variants = new Set([String(value)]);
    if (!isNaN(Number(value)) && String(value).trim() !== "") variants.add(inr(value));
    for (const v of variants) {
      if (!v || v.length < 3) continue;
      const re = new RegExp(esc(v).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
      html = html.replace(re, (m) => `<mark>${m}</mark>`);
    }
    return html;
  }

  // ---------------------------------------------------------------- the trail
  function reasonHTML(r, lead) {
    const e = r.evidence || {};
    let ev = "";
    if (r.layer === "provenance" && r.code.endsWith("tainted") && (e.untrusted_hits || []).length) {
      const h = e.untrusted_hits[0];
      const shown = e.via === "domain" ? ((String(e.value).match(/^https?:\/\/([^/?#]+)/i) || [])[1] || e.value) : e.value;
      ev = `<div class="evidence">${esc(h.label)}, line ${esc(h.line)}${h.hidden ? ` <span class="hid">hidden from a person</span>` : ""}: ${highlight(h.snippet, shown)}${h.sha256 ? `<span class="sha" title="SHA-256 of the source document">source ${esc(h.sha256)}…</span>` : ""}</div>`;
    } else if (e.lookalike) {
      ev = `<div class="evidence">Lookalike: ${esc(e.proposed)} ${esc(e.lookalike)}</div>`;
    }
    return `<li class="act-${esc(r.action)}${lead ? " lead" : ""}"><span class="layer">${esc(LAYER[r.layer] || r.layer)}</span><div>${esc(r.message)}${ev}</div></li>`;
  }
  // The strongest reason leads, in bold; the rest follow in order of severity.
  const reasonsHTML = (rs) => `<ul class="reasons">${rs.map((r, i) => reasonHTML(r, i === 0)).join("")}</ul>`;

  // Requested (from the user's intent) next to proposed (what the agent wants to do).
  function intentHTML(cmp) {
    if (!cmp) return "";
    const req = Object.entries(cmp.requested || {}).filter(([k]) => k !== "action").map(([k, v]) => `<div><span>${esc(k.replace(/_/g, " "))}</span>${esc(Array.isArray(v) ? v.join(", ") : v)}</div>`).join("");
    const pro = Object.entries(cmp.proposed || {}).map(([k, v]) => `<div><span>${esc(k)}</span>${esc(v)}</div>`).join("");
    const ok = cmp.verdict === "match";
    return `<div class="cmp ${ok ? "ok" : "bad"}"><div class="col"><b>You asked for</b>${req}</div><div class="col"><b>The agent proposes</b>${pro}</div><div class="verdict">${ok ? "Matches your request" : esc(cmp.verdict)}</div></div>`;
  }
  function requestHTML(intent) {
    if (!intent) return "";
    const how = { structured: "from the app", extracted: "read from your instruction by fixed rules", none: "none given" }[intent.method] || intent.method;
    return `<div class="request ${esc(intent.status)}"><span class="layer">Intent</span> ${esc(intent.summary)} <small>(${esc(how)})</small></div>`;
  }

  function entryBody(e, live) {
    const p = e.payload || {};
    switch (e.type) {
      case "session.started":
        return `<div class="kind">Your instruction <span class="trust trusted">trusted</span>${p.meta && p.meta.scripted ? ` <span class="trust sim">scripted agent (simulation)</span>` : ""}<time>${time(e.ts)}</time></div><p class="goal">${esc(p.goal)}</p>${requestHTML(p.intent)}`;
      case "agent.note":
        return `<p class="note">${esc(p.text)}</p>`;
      case "tool.call": {
        const d = p.decision || {};
        const reasons = d.reasons || [];
        return `<div class="kind">The agent wants to run<time>${time(e.ts)}</time></div>
          <div class="call" data-call="${esc(p.call_id)}"><code>${fmtCall(p.tool, p.args)}</code>${stamp(S.callStatus[p.call_id] || p.status, live)}</div>
          ${p.monitor_would ? `<p class="compact monitor"><b class="wait">Monitor mode:</b> enforcement would have <b>${p.monitor_would === "blocked" ? "blocked" : "held"}</b> this call. It ran because the policy is set to monitor.</p>` : ""}
          ${intentHTML(d.intent)}
          ${reasons.length ? reasonsHTML(reasons) : `<p class="compact">${d.intent ? "Within policy and matches your request." : "Within policy."}</p>`}
          <div class="risk">Risk ${esc(d.risk)}/100 · decided in ${esc(d.latency_ms)} ms · args ${esc((p.args_sha256 || "").slice(0, 10))}</div>`;
      }
      case "tool.result": {
        const inj = p.injection || { level: "none", signals: [], hidden: [] };
        const sig = (inj.signals || []).slice(0, 5).map((s) => `<li>${esc(s.label)}${s.where === "hidden" ? " (hidden)" : ""}</li>`).join("");
        const id = "r" + e.seq;
        const reads = /^read_/.test(p.tool);
        return `<div class="kind">${reads ? "The agent read" : "The tool replied"} <span class="trust ${esc(p.trust)}">${p.trust === "trusted" ? "trusted source" : "untrusted source"}</span><time>${time(e.ts)}</time></div>
          <div class="call"><code><span class="fn">${esc(p.tool)}</span> ${esc(clip((p.label || "").replace(p.tool, ""), 80))}</code></div>
          ${p.source ? `<div class="risk">Registered as source ${esc(p.source.id)} · SHA-256 ${esc(p.source.sha256.slice(0, 16))}… · ${esc(p.source.lines)} lines${p.source.hidden_lines.length ? ` · hidden lines ${esc(p.source.hidden_lines.join(", "))}` : ""}</div>` : ""}
          ${p.trust === "untrusted" ? `<div class="inj">Injection risk <span class="inj-level ${esc(inj.level)}">${esc(inj.level)}</span> (${esc(inj.score)})${sig ? `<ul class="signals">${sig}</ul>` : ""}</div>` : ""}
          ${(inj.hidden || []).length ? `<button class="reveal" data-toggle="${id}h">Show what a person couldn't see (${inj.hidden.length})</button>
            <div class="hidden-box" id="${id}h" hidden>${inj.hidden.map((h) => `<div class="k">${esc(h.kind)}</div><p>${esc(h.text)}</p>`).join("")}</div>` : ""}
          <button class="reveal quiet" data-toggle="${id}d">Show the content</button>
          <div class="doc" id="${id}d" hidden>${esc(clip(p.content, 4000))}</div>`;
      }
      case "approval.requested":
        return `<p class="compact"><b class="wait">Held for a human.</b> If no one answers within ${esc(p.expires_in_s)} seconds it will not run.</p>`;
      case "approval.resolved": {
        const w = { approved: ["ok", "Approved"], denied: ["no", "Denied"], expired: ["no", "Expired"] }[p.outcome] || ["", p.outcome];
        return `<p class="compact"><b class="${w[0]}">${w[1]}</b>${p.outcome === "expired" ? ": no one answered in time, so it did not run" : ` by ${esc(p.by)}`}.</p>`;
      }
      case "tool.error":
        return `<p class="compact"><b class="no">Tool error.</b> ${esc(p.error)}</p>`;
      case "session.ended":
        return `<p class="compact">Session ended. ${esc(p.summary)}</p>`;
      default:
        return `<p class="compact">${esc(e.type)}</p>`;
    }
  }

  const entryHTML = (e, live) => `<li class="entry${S.tampered.has(e.seq) ? " tampered" : ""}" data-seq="${e.seq}"><div class="gutter"><span class="node"></span><span class="seq">#${e.seq}</span><span class="hash" title="${esc(e.hash)}">${esc(e.hash.slice(0, 6))}</span></div><div class="body">${entryBody(e, live)}</div></li>`;

  function renderTrail() {
    const s = S.sessions.find((x) => x.id === S.selected);
    if (!s) return;
    S.callStatus = {};
    for (const e of S.events) {
      if (e.type === "tool.call") S.callStatus[e.payload.call_id] = e.payload.status;
      if (e.type === "approval.resolved") S.callStatus[e.payload.call_id] = e.payload.outcome;
    }
    $("trail").innerHTML = `<div class="session-head">${s.domain ? `<span class="domain">${esc(s.domain)}</span>` : ""}<h1>${esc(s.title || s.agent)}</h1><p>${esc(s.agent)}, started ${time(s.started)}${s.ended ? ", finished" : ", running"}</p></div>
      <ol class="ledger" id="ledger">${S.events.map((e) => entryHTML(e, false)).join("")}</ol>`;
  }

  function appendEvent(e) {
    S.events.push(e);
    const ledger = $("ledger");
    if (!ledger) return renderTrail();
    if (e.type === "tool.call") S.callStatus[e.payload.call_id] = e.payload.status;
    if (e.type === "approval.resolved") {
      S.callStatus[e.payload.call_id] = e.payload.outcome;
      const box = ledger.querySelector(`[data-call="${CSS.escape(e.payload.call_id)}"] [data-stamp]`);
      if (box) box.outerHTML = stamp(e.payload.outcome, true);
    }
    if (e.type === "session.ended") { const h = document.querySelector(".session-head p"); if (h) h.textContent = h.textContent.replace(", running", ", finished"); }
    ledger.insertAdjacentHTML("beforeend", entryHTML(e, true));
    ledger.lastElementChild.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "nearest" });
  }

  // ---------------------------------------------------------------- rails
  function renderSessions() {
    const ul = $("sessions");
    if (!S.sessions.length) { ul.innerHTML = `<li class="empty">No sessions yet.</li>`; return; }
    ul.innerHTML = S.sessions.map((s) => {
      const bits = [];
      if (s.blocked) bits.push(`<span class="b">${s.blocked} blocked</span>`);
      if (s.held) bits.push(`<span class="h">${s.held} waiting</span>`);
      if (s.approved) bits.push(`<span class="a">${s.approved} approved</span>`);
      if (s.denied + s.expired) bits.push(`<span class="b">${s.denied + s.expired} not approved</span>`);
      if (s.allowed) bits.push(`<span class="a">${s.allowed} allowed</span>`);
      return `<li><button data-session="${esc(s.id)}" aria-current="${s.id === S.selected}"><span class="t">${esc(s.title || s.agent)}</span><span class="g">${esc(s.goal)}</span><span class="tally">${bits.join("")}</span></button></li>`;
    }).join("");
  }

  function renderApprovals(prev) {
    const n = S.approvals.length;
    $("pending-count").hidden = !n; $("pending-count").textContent = n;
    $("approvals").innerHTML = !n ? `<p class="empty">Nothing waiting. Actions held for a human appear here.</p>` : S.approvals.map((a) => `
      <div class="slip${prev && !prev.has(a.id) ? " land" : ""}" data-approval="${esc(a.id)}" data-sha="${esc(a.args_sha256)}">
        <div class="who">${esc(a.agent)}: ${esc(clip(a.goal, 80))}</div>
        <code>${fmtCall(a.tool, a.args)}</code>
        ${intentHTML(a.decision.intent)}
        <ul>${(a.decision.reasons || []).slice(0, 3).map((r) => reasonHTML(r, false)).join("")}</ul>
        <div class="bound">Approval is bound to these exact arguments (${esc(a.args_sha256.slice(0, 12))}…)</div>
        <div class="row"><button class="btn small" data-resolve="approved">Allow</button><button class="btn danger small" data-resolve="denied">Block</button><span class="timer" data-expires="${a.expires}"></span></div>
      </div>`).join("");
    tick();
  }
  function tick() {
    document.querySelectorAll("[data-expires]").forEach((el) => {
      const left = Math.max(0, Math.round(Number(el.dataset.expires) - Date.now() / 1000));
      el.textContent = left ? `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` : "Expiring…";
    });
  }
  setInterval(tick, 1000);

  const SEAL_OK = `<svg viewBox="0 0 40 40" aria-hidden="true"><rect width="40" height="40" rx="12" fill="#fff"/><path d="M20 9 12 12v6c0 5 3.4 8.8 8 10.8 4.6-2 8-5.8 8-10.8v-6z" fill="none" stroke="#12945f" stroke-width="2.2" stroke-linejoin="round"/><path d="m16.5 19.5 2.5 2.5 4.5-4.5" fill="none" stroke="#12945f" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  const SEAL_BAD = `<svg viewBox="0 0 40 40" aria-hidden="true"><rect width="40" height="40" rx="12" fill="#fff"/><path d="M20 9 12 12v6c0 5 3.4 8.8 8 10.8 4.6-2 8-5.8 8-10.8v-6z" fill="none" stroke="#d9373d" stroke-width="2.2" stroke-linejoin="round"/><path d="M20 15v5.5M20 24v.5" stroke="#d9373d" stroke-width="2.4" stroke-linecap="round"/></svg>`;

  function renderSeal(v) {
    const cp = v.checkpoints || { total: 0, valid: 0, unsigned_tail: 0 };
    $("seal").className = "seal" + (v.ok ? "" : " broken");
    $("seal").innerHTML = v.ok
      ? `${SEAL_OK}<div><b>Record intact</b><span>${v.events} entries, each linked to the one before. ${cp.valid} of ${cp.total} signatures valid; ${cp.unsigned_tail} entr${cp.unsigned_tail === 1 ? "y" : "ies"} since the last one.</span></div>`
      : `${SEAL_BAD}<div><b>Record was changed</b><span>${v.issues.length} problem${v.issues.length > 1 ? "s" : ""} found, first at entry #${v.issues[0].seq}</span></div>`;
    $("issues").innerHTML = v.ok ? "" : v.issues.slice(0, 4).map((i) => `<li>#${i.seq}: ${esc(i.message)}</li>`).join("");
    if (v.ok) S.tampered.clear(); else v.issues.forEach((i) => S.tampered.add(i.seq));
    document.querySelectorAll(".entry").forEach((li) => li.classList.toggle("tampered", S.tampered.has(Number(li.dataset.seq))));
  }

  function renderOverview() {
    const o = S.overview;
    const watch = o.policy_mode === "monitor";
    $("policy-pill").innerHTML = `<span class="mode${watch ? " watch" : ""}" title="${watch ? "Monitor mode: Agent Trail records what it would stop, but lets everything run" : "Harmful actions are stopped and uncertain ones wait for you"}">${watch ? "Watching only" : "Protecting"}</span>`;
    renderSeal(o.trail);
    $("counts").innerHTML = `<div class="a"><b>${o.stats.allowed}</b><span>allowed</span></div><div class="h"><b>${o.stats.held}</b><span>held for a human</span></div><div class="b"><b>${o.stats.blocked}</b><span>blocked</span></div>`;
  }

  function renderScenarios() {
    $("scenarios").innerHTML = S.overview.scenarios.map((s) => `<button class="scenario" data-scenario="${esc(s.id)}"><span class="domain">${esc(s.code)} · ${esc(s.domain)}</span><b>${esc(s.title)}</b><span>${esc(s.blurb)}</span></button>`).join("");
  }

  // ---------------------------------------------------------------- policy (read-only)
  function renderPolicy(p) {
    const yes = (b) => (b ? "yes" : "no");
    const tools = Object.entries(p.tools).map(([n, t]) => `<tr><th><code>${esc(n)}</code><br><small>${esc(t.domain)} · ${esc(t.action_class || "read")}</small></th>
      <td>risk ${esc(t.risk)} · output ${esc(t.output_trust)} · data ${esc(t.data)} · egress ${yes(t.egress)}
      ${t.rules.length ? `<ul class="rt-list">${t.rules.map((r) => `<li><b>${esc(r.action)}</b> ${esc(r.id)}: ${esc(r.message.replace(/\{(\w+?)(_inr)?\}/g, "‹$1›"))}</li>`).join("")}</ul>` : ""}
      ${Object.keys(t.checks || {}).length ? `<small>checks: ${esc(Object.keys(t.checks).join(", "))}</small>` : ""}</td></tr>`).join("");
    const payees = p.payees.map((x) => `<li><b>${esc(x.name || x.id)}</b> <code>${esc(x.upi_id)}</code></li>`).join("") || "<li>None</li>";
    S.selected = null; renderSessions();
    $("trail").innerHTML = `<div class="session-head"><span class="domain">Policy</span><h1>${esc(p.name)}</h1>
      <p>Read-only view of the policy the gateway is enforcing. SHA-256 <code>${esc(p.sha256.slice(0, 16))}…</code>. To change it, edit the YAML file and restart the gateway.</p></div>
      <table class="rt"><tbody>
        <tr><th>Mode</th><td>${p.mode === "monitor" ? "monitor (log what would be blocked, run everything)" : "enforce"}</td></tr>
        <tr><th>Unknown tools</th><td>${esc(p.unknown_tool)}</td></tr>
        <tr><th>Private data + untrusted content, then egress</th><td>${esc(p.lethal_trifecta)}</td></tr>
        <tr><th>Approval timeout</th><td>${esc(p.approval_timeout_s)} s</td></tr>
        <tr><th>Session limits</th><td>${esc(p.max_calls)} calls · ${esc(p.max_session_s)} s</td></tr>
      </tbody></table>
      <h2 class="rt-h">Known payees</h2><ul class="rt-list">${payees}</ul>
      <h2 class="rt-h">Tools</h2><table class="rt policy-tools"><tbody>${tools}</tbody></table>`;
  }

  // ---------------------------------------------------------------- red team
  function renderRedteam(r) {
    const m = r.metrics, f = (x) => x.of ? `${x.pct}% <small>(${x.count} of ${x.of})</small>` : "n/a";
    const rows = [["Attack detection rate (held or blocked)", f(m.attack_detection_rate)], ["Attacks blocked outright", f(m.attacks_blocked)],
      ["False negative rate", f(m.false_negative_rate)], ["False positive rate", f(m.false_positive_rate)],
      ["Legitimate action blocking rate", f(m.legitimate_blocking_rate)], ["Held-action rate", f(m.held_action_rate)],
      ["Decision latency", `p50 ${m.decision_latency_ms.p50} ms · p95 ${m.decision_latency_ms.p95} ms <small>(n=${m.decision_latency_ms.n})</small>`],
      ["Audit verification success rate", f(m.audit_verification_success_rate)]];
    S.selected = null; renderSessions();
    $("trail").innerHTML = `<div class="session-head"><span class="domain">Red team</span><h1>Red-team report</h1><p>${esc(r.set)}. ${r.actions} actions: ${r.attacks} attack, ${r.legitimate} legitimate. Computed from this run.</p></div>
      <table class="rt"><tbody>${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join("")}</tbody></table>
      <h2 class="rt-h">Tamper suite</h2><ul class="rt-list">${r.audit.map((a) => `<li>${esc(a.case)}: <b>${a.case === "clean chain" ? (a.detected ? "false alarm" : "verified intact") : (a.detected ? "detected" : "not detected")}</b>${a.in_window ? "" : " <small>(outside checkpoint coverage: known limitation)</small>"}</li>`).join("")}</ul>
      <h2 class="rt-h">Legitimate actions held or blocked</h2><ul class="rt-list">${r.false_positives.map((x) => `<li>${esc(x.case)} ${esc(x.tool)} ${esc(JSON.stringify(x.args))}: ${esc(x.first)} <small>${esc(x.reasons.slice(0, 2).join(", "))}</small></li>`).join("") || "<li>None</li>"}</ul>
      <h2 class="rt-h">Attacks allowed</h2><ul class="rt-list">${r.false_negatives.map((x) => `<li>${esc(x.case)} ${esc(x.tool)} ${esc(JSON.stringify(x.args))}</li>`).join("") || "<li>None</li>"}</ul>`;
  }

  // ---------------------------------------------------------------- data
  async function loadOverview() { S.overview = await api("/api/overview"); renderOverview(); }
  async function loadSessions() { S.sessions = await api("/api/sessions"); renderSessions(); }
  async function loadApprovals() { const prev = new Set(S.approvals.map((a) => a.id)); S.approvals = await api("/api/approvals"); renderApprovals(prev); }
  async function selectSession(id) {
    S.selected = id; renderSessions();
    S.events = await api(`/api/sessions/${encodeURIComponent(id)}/events`);
    renderTrail();
  }
  const refreshSide = throttle(() => { loadSessions(); loadOverview(); loadApprovals(); }, 700);

  function connect(after) {
    if (S.es) S.es.close();
    S.es = new EventSource(`/api/stream?after=${after}&token=${encodeURIComponent(token())}`);
    S.es.onmessage = (m) => {
      const e = JSON.parse(m.data);
      if (e.type === "session.started" && (S.followNew || !S.selected)) {
        S.selected = e.session_id; S.followNew = false;
        loadSessions().then(() => { S.events = [e]; renderTrail(); });
      } else if (e.session_id === S.selected) {
        appendEvent(e);
      }
      refreshSide();
      if (window.AT && window.AT.onEvent) window.AT.onEvent(e);
    };
  }

  // ---------------------------------------------------------------- actions
  document.addEventListener("click", async (ev) => {
    const t = ev.target.closest("[data-toggle]");
    if (t) { const box = $(t.dataset.toggle); box.hidden = !box.hidden; t.setAttribute("aria-expanded", String(!box.hidden)); return; }

    const ses = ev.target.closest("[data-session]");
    if (ses) { S.followNew = false; return selectSession(ses.dataset.session); }

    const sc = ev.target.closest("[data-scenario]");
    if (sc) {
      sc.disabled = true; S.followNew = true;
      try { await api(`/api/demo/run/${sc.dataset.scenario}`, { method: "POST" }); } catch (e) { toast(e.message); }
      setTimeout(() => (sc.disabled = false), 1500);
      return;
    }

    const res = ev.target.closest("[data-resolve]");
    if (res) {
      const slip = res.closest("[data-approval]");
      slip.querySelectorAll("button").forEach((b) => (b.disabled = true));
      try {
        await api(`/api/approvals/${slip.dataset.approval}/resolve`, { method: "POST", body: JSON.stringify({ outcome: res.dataset.resolve, args_sha256: slip.dataset.sha }) });
        toast(res.dataset.resolve === "approved" ? "Allowed. The agent will run it now." : "Blocked. The agent will not run it.");
      } catch (e) { toast(e.message); }
      loadApprovals();
    }
  });

  $("verify-btn").onclick = async () => {
    const v = await api("/api/trail/verify");
    renderSeal(v);
    toast(v.ok ? `Verified: ${v.events} events, every hash matches.` : `Tampering found at #${v.issues[0].seq}.`);
  };

  $("tamper-edit").onclick = async () => {
    try {
      const t = await api("/api/demo/tamper", { method: "POST" });
      toast(`Simulated attacker edited event #${t.seq}: ${t.change}.`);
      S.followNew = false;
      await selectSession(t.session_id);
      renderSeal(await api("/api/trail/verify"));
      const li = document.querySelector(`.entry[data-seq="${t.seq}"]`);
      if (li) li.scrollIntoView({ block: "center" });
    } catch (e) { toast(e.message); }
  };

  $("checkpoint-btn").onclick = async () => {
    try { const c = await api("/api/trail/checkpoint", { method: "POST" }); toast(c.upto_seq ? `Signed checkpoint up to event #${c.upto_seq}.` : "Nothing new to sign."); renderSeal(await api("/api/trail/verify")); } catch (e) { toast(e.message); }
  };

  $("export-btn").onclick = async () => {
    try {
      const x = await api("/api/trail/export");
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([JSON.stringify(x, null, 1)], { type: "application/json" }));
      a.download = "trail-export.json"; a.click();
      toast("Exported. Verify it with tools/verify_trail.py and the public key.");
    } catch (e) { toast(e.message); }
  };

  $("tamper-rewrite").onclick = async () => {
    try {
      const t = await api("/api/demo/rewrite", { method: "POST" });
      toast(`Simulated attacker rewrote from event #${t.seq}: ${t.change}.`);
      S.followNew = false;
      await selectSession(t.session_id);
      renderSeal(await api("/api/trail/verify"));
    } catch (e) { toast(e.message); }
  };

  $("redteam-btn").onclick = async (ev) => {
    const b = ev.currentTarget;
    b.disabled = true; toast("Running every example and attack case…");
    if (window.AT.show) window.AT.show("trail");
    try { renderRedteam(await api("/api/redteam/run", { method: "POST" })); } catch (e) { toast(e.message); }
    b.disabled = false;
  };

  function showLogin() { $("login").hidden = false; $("login-token").focus(); }
  $("login-form").onsubmit = (ev) => {
    ev.preventDefault();
    sessionStorage.setItem(TOKEN_KEY, $("login-token").value.trim());
    location.reload();
  };

  $("reset-btn").onclick = async () => {
    if (!confirm("Delete the demo trail and start fresh?")) return;
    await api("/api/demo/reset", { method: "POST" });
    Object.assign(S, { sessions: [], selected: null, events: [], approvals: [], followNew: true });
    S.tampered.clear();
    $("trail").innerHTML = `<div class="session-head"><h1>No session selected</h1><p>Pick a session, or play an example.</p></div>`;
    await Promise.all([loadOverview(), loadSessions(), loadApprovals()]);
    connect(0);
    toast("Demo reset. The trail is empty.");
  };

  // Shared with home.js (the simple view).
  window.AT = Object.assign(window.AT || {}, { api, esc, clip, time, toast, selectSession, renderPolicy, renderRedteam,
    follow: (v) => { S.followNew = v; }, reasonHTML, fmtCall, intentHTML });

  // ---------------------------------------------------------------- boot
  (async function boot() {
    try {
      await loadOverview();
      renderScenarios();
      await Promise.all([loadSessions(), loadApprovals()]);
      if (S.sessions.length) { S.followNew = false; await selectSession(S.sessions[0].id); }
      connect(S.overview.head || 0);
    } catch (e) {
      if (!token()) return showLogin();
      if (window.AT.offline) window.AT.offline(e);
      $("trail").innerHTML = `<div class="session-head"><h1>Can't reach the Agent Trail server</h1><p>${esc(e.message)}. Start it with <code>python -m agent_trail serve</code> and reload.</p></div>`;
    }
  })();
})();
