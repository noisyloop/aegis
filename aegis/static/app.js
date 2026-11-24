"use strict";
// All dynamic text goes through textContent (finding/alert text can be attacker-influenced).
const $app = document.getElementById("app");
let token = null, me = null, stream = null;
try { token = sessionStorage.getItem("aegis_token"); } catch (e) { /* storage may be blocked */ }

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) if (c != null) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
const chip = (t, cls) => h("span", {class: "chip " + (cls || t)}, t);
const when = ts => ts ? new Date(ts * 1000).toLocaleString() : "never";
const pct = v => v == null ? h("span", {class: "mute"}, "n/a") : h("div", {class: "bar", title: v.toFixed(1) + "%"}, (() => { const i = h("i"); i.style.width = Math.min(100, v) + "%"; return i; })());

async function api(method, path, body) {
  const r = await fetch(path, {method, headers: {"Content-Type": "application/json", ...(token ? {Authorization: "Bearer " + token} : {})},
                               body: body === undefined ? undefined : JSON.stringify(body)});
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && token) { logout(); throw new Error("session expired"); }
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
function toast(msg) { const t = h("div", {class: "toast"}, msg); document.body.append(t); setTimeout(() => t.remove(), 6000); }
const act = (fn, after) => async () => { try { await fn(); } catch (e) { toast(e.message); } if (after) after(); };

function logout() { token = null; try { sessionStorage.removeItem("aegis_token"); } catch (e) {} if (stream) stream.abort(); render(); }

function loginView() {
  const u = h("input", {placeholder: "username", autocomplete: "username"}), p = h("input", {type: "password", placeholder: "password", autocomplete: "current-password"});
  const err = h("div", {class: "err"});
  const go = async () => { try { const r = await api("POST", "/api/login", {username: u.value, password: p.value}); token = r.token;
    try { sessionStorage.setItem("aegis_token", token); } catch (e) {} render(); } catch (e) { err.textContent = e.message; } };
  p.addEventListener("keydown", e => e.key === "Enter" && go());
  return h("div", {class: "login card"}, h("h2", {}, "Aegis sign in"), u, p, h("button", {class: "primary", onclick: go}, "Sign in"), err);
}

const PAGES = ["overview", "threats", "shields", "alerts", "audit", "admin"];
async function render() {
  if (!token) return $app.replaceChildren(loginView());
  try { me = await api("GET", "/api/me"); } catch (e) { return $app.replaceChildren(loginView()); }
  const page = (location.hash.slice(2) || "overview").split("/");
  const main = h("main");
  $app.replaceChildren(h("header", {}, h("b", {}, "Aegis"),
    h("nav", {}, PAGES.filter(p => p !== "admin" || me.role === "admin").map(p => h("a", {href: "#/" + p, class: page[0] === p ? "on" : ""}, p[0].toUpperCase() + p.slice(1)))),
    h("span", {class: "mute"}, me.username + " (" + me.role + ")"), h("button", {onclick: logout}, "Sign out")), main);
  try { await (VIEWS[page[0]] || VIEWS.overview)(main, page[1]); } catch (e) { main.append(h("p", {class: "err"}, e.message)); }
  startStream();
}
window.addEventListener("hashchange", render);

function startStream() {
  if (stream) return;
  stream = new AbortController();
  (async () => {
    try {
      const r = await fetch("/api/stream", {headers: {Authorization: "Bearer " + token}, signal: stream.signal});
      const rd = r.body.getReader(), dec = new TextDecoder(); let buf = "";
      for (;;) {
        const {value, done} = await rd.read(); if (done) break;
        buf += dec.decode(value, {stream: true});
        let i; while ((i = buf.indexOf("\n\n")) >= 0) { const ev = buf.slice(0, i); buf = buf.slice(i + 2);
          const m = /^event: (\w+)\ndata: (.*)$/m.exec(ev); if (!m) continue;
          if (m[1] === "alert") { const a = JSON.parse(m[2]); toast("[" + a.severity + "] " + a.title); }
          clearTimeout(startStream.t); startStream.t = setTimeout(refreshLive, 400); }
      }
    } catch (e) { /* aborted or dropped */ }
    stream = null; if (token) setTimeout(startStream, 5000);
  })();
}
function refreshLive() { if (["", "#/overview", "#/alerts", "#/threats"].includes(location.hash) && !document.querySelector("input:focus,textarea:focus")) render(); }

function table(cols, rows, onclick) {
  return h("table", {}, h("thead", {}, h("tr", {}, cols.map(c => h("th", {}, c)))),
    h("tbody", {}, rows.map(r => { const tr = h("tr", onclick ? {class: "click", onclick: () => onclick(r)} : {}, r.cells.map(c => h("td", {}, c))); return tr; })));
}

function spark(canvas, series, color) {
  const w = canvas.width = canvas.clientWidth * 2, ht = canvas.height = 240, ctx = canvas.getContext("2d");
  ctx.strokeStyle = getComputedStyle(document.body).getPropertyValue("--line"); ctx.lineWidth = 1;
  for (const y of [0, 50, 100]) { ctx.beginPath(); ctx.moveTo(0, ht - y * ht / 100); ctx.lineTo(w, ht - y * ht / 100); ctx.stroke(); }
  const pts = series.filter(p => p[1] != null); if (pts.length < 2) return;
  const t0 = pts[0][0], t1 = pts[pts.length - 1][0] || t0 + 1;
  ctx.strokeStyle = color; ctx.lineWidth = 3; ctx.beginPath();
  pts.forEach(([t, v], i) => { const x = (t - t0) / ((t1 - t0) || 1) * w, y = ht - Math.min(100, v) * ht / 100; i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
  ctx.stroke();
}

const VIEWS = {
  async overview(main, hostId) {
    const o = await api("GET", "/api/overview"), c = o.counts;
    const tile = (n, l, cls) => h("div", {class: "tile " + (cls || "")}, h("div", {class: "n"}, n), h("div", {class: "l"}, l));
    main.append(h("div", {class: "tiles"},
      tile(c.protected + "/" + c.hosts, "protected systems", c.protected === c.hosts && c.hosts ? "ok" : "bad"),
      tile(c.active_shields, "active shields"), tile(c.open_findings, "open threats"),
      tile(c.critical_findings, "critical/high", c.critical_findings ? "bad" : ""),
      tile(c.pending_approval, "awaiting approval"), tile(c.open_alerts, "unacked alerts", c.open_alerts ? "bad" : "")));
    main.append(h("h2", {}, "Systems"), o.hosts.length ? table(["Host", "State", "Shirudo", "CPU", "Memory", "Last seen"], o.hosts.map(x => ({id: x.id, cells: [
      x.name, chip(x.online ? "online" : "offline", x.online ? "ok" : "bad"), x.shirudo ? chip(x.shirudo, x.shirudo === "ok" ? "ok" : "bad") : h("span", {class: "mute"}, "no shirudo"),
      pct(x.latest && x.latest.cpu), pct(x.latest && x.latest.mem), when(x.last_seen)]})), r => location.hash = "#/overview/" + r.id)
      : h("p", {class: "mute"}, "No hosts yet. An admin can add one under Admin."));
    if (hostId) {
      const m = await api("GET", "/api/hosts/" + hostId + "/metrics?minutes=60");
      const cc = h("canvas"), mc = h("canvas");
      main.append(h("h2", {}, "Host #" + hostId + ", last hour"), h("div", {class: "card"}, h("div", {class: "mute"}, "CPU %"), cc, h("div", {class: "mute"}, "Memory %"), mc));
      spark(cc, m.map(p => [p.ts, p.cpu]), "#1f6feb"); spark(mc, m.map(p => [p.ts, p.mem]), "#b26a00");
    }
  },

  async threats(main) {
    const f = await api("GET", "/api/findings");
    const cve = h("input", {placeholder: "CVE-2026-12345 (optional)"}), title = h("input", {placeholder: "title"}), detail = h("textarea", {placeholder: "details", rows: 2});
    const sev = h("select", {}, ["medium", "high", "critical", "low", "info"].map(s => h("option", {}, s)));
    main.append(h("h2", {}, "Report a vulnerability"), h("div", {class: "row"}, cve, title, sev, detail,
      h("button", {class: "primary", onclick: act(() => api("POST", "/api/findings", {cve: cve.value || null, title: title.value, severity: sev.value, detail: detail.value}), render)}, "Add")),
      h("h2", {}, "Threats and findings"),
      table(["#", "Severity", "Title", "Host", "Source", "Status", ""], f.map(x => ({cells: [x.id, chip(x.severity), h("div", {}, x.title, x.cve ? " (" + x.cve + ")" : "", x.detail ? h("pre", {}, x.detail) : null), x.host || "", x.source, x.status,
        h("div", {class: "row"}, h("button", {onclick: act(async () => { const r = await api("POST", "/api/findings/" + x.id + "/propose"); location.hash = "#/shields/" + r.shield_id; })}, "Propose shield"),
          x.status === "open" ? h("button", {onclick: act(() => api("POST", "/api/findings/" + x.id + "/status", {status: "resolved"}), render)}, "Resolve") : null)]}))));
  },

  async shields(main, id) {
    if (id) return shieldDetail(main, id);
    const s = await api("GET", "/api/shields");
    main.append(h("h2", {}, "Shields"), s.length ? table(["#", "Name", "State", "Origin", "Author", "Artifact"], s.map(x => ({id: x.id, cells: [x.id, x.name, chip(x.state, x.state === "approved" || x.state === "deployed" ? "ok" : x.state), x.origin, x.created_by, (x.artifact_sha256 || "none").slice(0, 12)]})),
      r => location.hash = "#/shields/" + r.id) : h("p", {class: "mute"}, "No shields yet. Propose one from a finding."));
  },

  async alerts(main) {
    const a = await api("GET", "/api/alerts");
    main.append(h("h2", {}, "Alerts"), table(["When", "Severity", "Alert", "Detail", ""], a.map(x => ({cells: [when(x.ts), chip(x.severity), x.title, x.detail || "",
      x.acked ? "acked" : h("button", {onclick: act(() => api("POST", "/api/alerts/" + x.id + "/ack"), render)}, "Ack")]}))));
  },

  async audit(main) {
    const [a, v] = await Promise.all([api("GET", "/api/audit"), api("GET", "/api/audit/verify")]);
    main.append(h("h2", {}, "Audit log"), h("p", {}, v.ok ? chip("hash chain intact (" + v.rows + " entries)", "ok") : chip("CHAIN BROKEN at #" + v.first_bad_seq, "critical")),
      table(["#", "When", "Actor", "Action", "Target", "Detail"], a.map(x => ({cells: [x.seq, when(x.ts), x.actor, x.action, x.target || "", x.detail || ""]}))));
  },

  async admin(main) {
    const u = await api("GET", "/api/users"), out = h("pre", {});
    const hn = h("input", {placeholder: "new host name"});
    const un = h("input", {placeholder: "username"}), pw = h("input", {type: "password", placeholder: "password (12+ chars)"}), role = h("select", {}, ["viewer", "analyst", "approver", "admin"].map(r => h("option", {}, r)));
    main.append(h("h2", {}, "Add host"), h("div", {class: "row"}, hn, h("button", {class: "primary", onclick: act(async () => { const r = await api("POST", "/api/hosts", {name: hn.value}); out.textContent = "Host token (shown once):\n" + r.token; })}, "Register")), out,
      h("h2", {}, "Users"), h("div", {class: "row"}, un, pw, role, h("button", {class: "primary", onclick: act(() => api("POST", "/api/users", {username: un.value, password: pw.value, role: role.value}), render)}, "Create")),
      table(["User", "Role", "Disabled"], u.map(x => ({cells: [x.username, x.role, x.disabled ? "yes" : "no"]}))));
  },
};

async function shieldDetail(main, id) {
  const [s, o] = await Promise.all([api("GET", "/api/shields/" + id), api("GET", "/api/overview")]);
  const role = {viewer: 1, analyst: 2, approver: 3, admin: 4}[me.role];
  const post = (p, b) => act(async () => { const r = await api("POST", "/api/shields/" + id + p, b || {}); if (r.detail) toast((r.passed ? "passed: " : "FAILED: ") + r.detail); }, render);
  const comment = h("input", {placeholder: "decision comment"});
  const picks = o.hosts.map(x => { const cb = h("input", {type: "checkbox", value: x.id, disabled: !x.online}); return h("label", {}, cb, " " + x.name + "  "); });
  const chosen = () => picks.map(l => l.firstChild).filter(c => c.checked).map(c => +c.value);
  main.append(h("h2", {}, "Shield #" + s.id + ": " + s.name + " "), h("p", {}, chip(s.state), " origin " + s.origin + ", by " + s.created_by + ", artifact " + (s.artifact_sha256 || "none")),
    s.rationale ? h("pre", {}, s.rationale) : null, s.source_c ? h("pre", {}, s.source_c) : null,
    h("div", {class: "row"},
      s.has_source && role >= 2 ? h("button", {onclick: post("/build")}, "Build (shirudo)") : null,
      role >= 2 ? h("button", {onclick: post("/validate/static"), disabled: !s.artifact_sha256 || !s.has_source}, "Static check") : null,
      role >= 2 ? h("button", {onclick: post("/validate/sandbox"), disabled: !s.artifact_sha256}, "Sandbox validate") : null,
      role >= 2 ? h("button", {onclick: post("/request-approval"), disabled: s.state !== "built"}, "Request approval") : null),
    role >= 3 && s.state === "pending_approval" ? h("div", {class: "row"}, comment,
      h("button", {class: "primary", onclick: post("/decision", {decision: "approve", comment: comment.value})}, "Approve"),
      h("button", {class: "danger", onclick: post("/decision", {decision: "reject", comment: comment.value})}, "Reject")) : null,
    role >= 3 && (s.state === "approved" || s.state === "deployed") ? h("div", {class: "row"}, "Deploy to:", picks,
      h("button", {class: "primary", onclick: act(async () => { await api("POST", "/api/shields/" + id + "/deploy", {host_ids: chosen()}); }, render)}, "Deploy"),
      h("button", {class: "danger", onclick: post("/rollback")}, "Roll back all")) : null,
    h("h2", {}, "Validation"), table(["Kind", "Result", "Artifact", "By", "When", "Detail"], s.validations.map(v => ({cells: [v.kind, chip(v.passed ? "passed" : "failed", v.passed ? "ok" : "bad"), v.artifact_sha256.slice(0, 12), v.actor, when(v.ts), v.detail]}))),
    h("h2", {}, "Approvals"), table(["Decision", "By", "Comment", "When"], s.approvals.map(a => ({cells: [a.decision, a.approver, a.comment || "", when(a.ts)]}))),
    h("h2", {}, "Deployments"), table(["Host", "State", "Reason", "Updated"], s.deployments.map(d => ({cells: [d.host, chip(d.state, d.state === "active" ? "ok" : d.state), d.reason || "", when(d.updated)]}))));
}

render();
