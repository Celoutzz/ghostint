"use strict";
/* Ghostint UI. Tudo é montado via DOM (textContent): dado vindo de fonte externa nunca vira HTML.
   Sem bibliotecas externas e sem atributos style inline (a CSP bloqueia); estilos dinâmicos usam a CSSOM. */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const LEVEL = {critical: "Crítico", high: "Alto", medium: "Médio", low: "Baixo", unknown: "Sem dados"};
const VERDICT_LEVEL = {critical: "Reputação crítica", high: "Reputação alta", medium: "Reputação média", low: "Reputação baixa", unknown: "Sem dados"};
const VERDICT = {malicious: "Malicioso", suspicious: "Suspeito", noise: "Ruído de internet", clean: "Sem detecções", benign: "Benigno", unknown: "Sem opinião"};
const STATUS = {not_found: "Sem registro", error: "Erro", no_key: "Sem chave", ok: "OK"};
const TYPE_CODE = {ip: "IP", domain: "DN", url: "URL", hash: "#"};
const SHOT_RE = /^https:\/\/urlscan\.io\/screenshots\/[0-9a-f-]{36}\.png$/;
const STATE = {current: null, caps: {urlscan_submit: false, urlscan_visibility: "unlisted"}, providers: [], stats: null, view: "summary", recentAll: false};

/* ---------- utilidades ---------- */
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "style" && typeof v === "object") Object.assign(e.style, v);
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) e.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return e;
}
const NS = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...kids) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null && v !== false) e.setAttribute(k, v);
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) e.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return e;
}
const ICONS = {
  search: [["circle", 11, 11, 7], ["path", "M21 21l-4.3-4.3"]],
  menu: [["path", "M4 6h16M4 12h16M4 18h16"]],
  home: [["path", "M3 11l9-8 9 8M5 10v10h14V10"]],
  graph: [["circle", 6, 6, 2.5], ["circle", 18, 7, 2.5], ["circle", 12, 18, 2.5], ["path", "M8.3 6.4l7.4.4M7.4 8.2l3.4 7.6M16.7 9.3l-3.5 6.4"]],
  db: [["path", "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"]],
  gear: [["circle", 12, 12, 3], ["path", "M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"]],
  bug: [["path", "M8 2l1.5 2M16 2l-1.5 2M9 7h6a3 3 0 0 1 3 3v3a6 6 0 0 1-12 0v-3a3 3 0 0 1 3-3zM12 22v-9M3 10l3 1M21 10l-3 1M3 17l3-1.5M21 17l-3-1.5"]],
  doc: [["path", "M6 2h8l5 5v15H6zM14 2v5h5M9 13h7M9 17h7"]],
  refresh: [["path", "M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"]],
  alert: [["path", "M12 3l10 18H2zM12 10v5M12 18v.5"]],
  shield: [["path", "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"], ["path", "M9 12l2 2 4-4"]],
};
function icon(name) {
  return s("svg", {class: "ic", viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false"},
    ICONS[name].map(p => p[0] === "circle" ? s("circle", {cx: p[1], cy: p[2], r: p[3]}) : s("path", {d: p[1]})));
}
const safeUrl = u => (typeof u === "string" && /^https?:\/\//i.test(u)) ? u : null;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const join = (arr, sep = " · ") => arr.filter(Boolean).flatMap((x, i) => i ? [sep, x] : [x]);
const plural = (n, a, b) => n === 1 ? a : b;

/* Datas: padrão Dia-Mês-Ano; horários convertidos para Brasília (UTC-3). */
const TZ = "America/Sao_Paulo";
const dtf = new Intl.DateTimeFormat("pt-BR", {timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23"});
function brDate(iso, time = true) {
  if (!iso) return "";
  if (iso.length <= 10) { const [y, m, d] = iso.split("-"); return `${d}-${m}-${y}`; }
  const dt = new Date(iso);
  if (isNaN(dt)) return iso;
  const p = Object.fromEntries(dtf.formatToParts(dt).map(x => [x.type, x.value]));
  return `${p.day}-${p.month}-${p.year}` + (time ? ` ${p.hour}:${p.minute}` : "");
}
function ago(iso) {
  const t = Date.parse(iso); if (isNaN(t)) return "";
  const d = Math.floor((Date.now() - t) / 86400000);
  if (d < 0) return ""; if (d === 0) return "hoje"; if (d === 1) return "há 1 dia";
  if (d < 60) return `há ${d} dias`; if (d < 730) return `há ${Math.round(d / 30)} meses`; return `há ${Math.round(d / 365)} anos`;
}
function defang(v) {
  return String(v).replace(/^http/i, "hxxp").replace("://", "[://]").replace(/\./g, "[.]");
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) {
    let msg = `Erro ${r.status}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : msg; } catch { /* ignore */ }
    throw new Error(msg);
  }
  return r.json();
}
const post = (path, body) => api(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});

function toast(msg) {
  const t = h("div", {class: "toast", role: "status"}, msg);
  document.body.append(t); setTimeout(() => t.remove(), 1800);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copiado"); }
  catch { toast("Não consegui copiar"); }
}
const pill = (score, level) => h("span", {class: `pill l-${level}`}, score == null ? "n/d" : score);

/* ---------- navegação ---------- */
const ROUTES = [
  {path: "", title: "Investigação", icon: "home", label: "Investigação", render: pageDashboard},
  {path: "ataques", title: "Ataques recentes", icon: "alert", label: "Ataques recentes", render: pageAtaques},
  {path: "graph", title: "IOC Relationship Graph", icon: "graph", label: "Grafo de relações", render: pageGraph},
  {path: "cves", title: "Últimas CVEs", icon: "bug", label: "Últimas CVEs", render: pageCves},
  {path: "sources", title: "Fontes e APIs", icon: "db", label: "Fontes e APIs", render: pageSources},
  {path: "report", title: "Relatório detalhado", icon: "doc", label: "Relatório detalhado", render: pageReport, hidden: true},
];
function route() {
  const parts = location.hash.replace(/^#\/?/, "").split("/");
  return {def: ROUTES.find(r => r.path === parts[0]) || ROUTES[0], arg: parts[1]};
}
function drawNav(active) {
  const nav = $("#nav"); nav.replaceChildren();
  for (const r of ROUTES) {
    if (r.hidden) continue;
    nav.append(h("a", {href: "#/" + r.path, "aria-current": r === active ? "page" : null, onclick: () => {
      if (r === route().def) { if (r.path === "") STATE.current = null; go(); }  // clicar na página atual a reinicia
    }}, icon(r.icon), r.label));
  }
}
function closeMenu() {
  $("#side").classList.remove("open"); $("#scrim").hidden = true; $("#menuBtn").setAttribute("aria-expanded", "false");
}
function toggleMenu() {
  const open = !$("#side").classList.contains("open");
  $("#side").classList.toggle("open", open); $("#scrim").hidden = !open; $("#menuBtn").setAttribute("aria-expanded", String(open));
}
function go() {
  const {def, arg} = route();
  closeMenu(); drawNav(def);
  $("#pageTitle").textContent = def.title;
  document.title = `${def.title} · Ghostint`;
  const page = $("#page"); page.replaceChildren();
  def.render(page, arg);
  window.scrollTo({top: 0});
}

/* ---------- peças compartilhadas ---------- */
function srcLink(f) {
  const l = safeUrl(f.link);
  return l ? h("a", {href: l, target: "_blank", rel: "noopener noreferrer"}, f.source) : f.source;
}
function factWhen(f) {
  return f.date ? h("time", {datetime: f.date}, brDate(f.date), f.date.length > 10 ? "" : ` (${ago(f.date)})`) : h("span", null, "sem data na fonte");
}
function renderFact(f) {
  return h("li", {class: "fact"},
    h("span", {class: "badge fato", title: "Informação retornada por uma fonte"}, "Fato"),
    h("div", null, h("p", null, f.text), h("div", {class: "meta"}, join([srcLink(f), factWhen(f)]))));
}
function renderHyp(x) {
  return h("li", {class: "hyp"},
    h("span", {class: "badge hipotese", title: "Inferência do Ghostint, não confirmada"}, "Hipótese"),
    h("div", null, h("p", null, x.text),
      h("div", {class: "meta"}, join([`Base: ${x.basis.join(", ")}`, `confiança ${x.confidence}`, "não confirmada"]))));
}
function coverage(c) {
  const parts = [];
  if (c.with_data.length) parts.push(h("span", null, h("b", null, "Com dados: "), c.with_data.join(", ")));
  if (c.no_record.length) parts.push(h("span", null, h("b", null, "Sem registro: "), c.no_record.join(", ")));
  if (c.unavailable.length) parts.push(h("span", null, h("b", null, "Indisponíveis: "), c.unavailable.map(u => `${u.name} (${u.reason})`).join(", ")));
  return parts.length ? h("p", {class: "cov"}, join(parts)) : null;
}
function shotCard(sh) {
  if (!SHOT_RE.test(sh.url || "")) return null;
  return h("figure", {class: "shot"},
    h("a", {href: safeUrl(sh.report) || "#", target: "_blank", rel: "noopener noreferrer"},
      h("img", {src: sh.url, alt: "Screenshot da página, via urlscan.io", loading: "lazy", referrerpolicy: "no-referrer"})),
    h("figcaption", null, join(["Screenshot (urlscan.io)", brDate(sh.date, false), (sh.page_url || "").slice(0, 90)])));
}
function scanBox(r) {
  if (!STATE.caps.urlscan_submit || !(r.type === "url" || r.type === "domain")) return null;
  const status = h("span", {class: "meta"});
  const res = h("div", {class: "scanres"});
  const btn = h("button", {class: "btn ghost", onclick: async () => {
    if (!confirm(`Pedir ao urlscan.io uma varredura NOVA de:\n${r.ioc}\n\nO urlscan.io vai visitar o site agora e o dono do site pode perceber a visita. A varredura fica "${STATE.caps.urlscan_visibility}" no urlscan.io. Continuar?`)) return;
    btn.disabled = true; res.replaceChildren(); status.textContent = "Enviando pedido…";
    try {
      const sc = await post("/api/urlscan/submit", {url: r.ioc});
      for (let i = 0; i < 24; i++) {
        status.textContent = `Varredura em andamento (${i * 5}s)…`;
        await sleep(5000);
        const p = await api(`/api/urlscan/scan/${sc.uuid}`);
        if (p.status === "pending") continue;
        if (p.status === "deleted") { status.textContent = "A varredura foi removida pelo urlscan.io."; btn.disabled = false; return; }
        status.textContent = `Varredura concluída, ${p.malicious ? "classificada como maliciosa" : "sem veredito malicioso do urlscan"}.`;
        res.append(shotCard({url: p.screenshot, report: p.report, date: new Date().toISOString(), page_url: (p.page && p.page.url) || ""}),
          h("p", {class: "meta"}, join([p.page && p.page.title ? `Título: ${p.page.title}` : null, p.page && p.page.ip ? `IP ${p.page.ip}` : null,
            p.page && p.page.status ? `HTTP ${p.page.status}` : null, p.categories && p.categories.length ? p.categories.join(", ") : null])));
        btn.disabled = false; return;
      }
      status.textContent = "A varredura ainda não terminou. Abra o relatório no urlscan.io em instantes.";
      res.append(h("a", {href: sc.report, target: "_blank", rel: "noopener noreferrer"}, "Abrir relatório no urlscan.io"));
    } catch (e) { status.textContent = e.message; }
    btn.disabled = false;
  }}, "Solicitar nova varredura no urlscan.io");
  return h("div", {class: "scanbox"}, btn, status, res);
}

/* ---------- briefing: resumo executivo + 5 tópicos como um bloco só ---------- */
function renderHero(b) {
  const hero = h("div", {class: "hero"}, h("h2", null, icon("shield"), "Resumo executivo"));
  let ul = null;
  for (const line of b.executive_summary) {
    if (line.startsWith("• ")) {
      const txt = line.slice(2), i = txt.lastIndexOf(" [");
      if (!ul) { ul = h("ul"); hero.append(ul); }
      ul.append(h("li", null, h("div", null, i > 0 ? txt.slice(0, i) : txt, i > 0 ? h("small", null, txt.slice(i + 2, -1)) : null)));
    } else { ul = null; hero.append(h("p", null, line)); }
  }
  return hero;
}
function renderTopic(sec, i, r) {
  const el = h("section", {class: "topic"},
    h("span", {class: "dot", "aria-hidden": "true"}, i + 1),
    h("h3", null, sec.title), h("p", {class: "sub"}, sec.subtitle));
  const keyFacts = sec.facts.filter(f => f.key), rest = sec.facts.filter(f => !f.key);
  if (keyFacts.length || sec.hypotheses.length) el.append(h("ul", {class: "items"}, keyFacts.map(renderFact), sec.hypotheses.map(renderHyp)));
  if (sec.empty_note) el.append(h("p", {class: "note"}, sec.empty_note));
  if (rest.length) el.append(h("details", {class: "more"}, h("summary", null, `Mais evidências (${rest.length})`), h("ul", {class: "items"}, rest.map(renderFact))));
  if (sec.key === "discovery") {
    const shots = (r.screenshots || []).map(shotCard).filter(Boolean);
    if (shots.length) el.append(h("div", {class: "subh"}, "Página (varredura existente)"), ...shots);
    const sb = scanBox(r); if (sb) el.append(sb);
  }
  if (sec.key === "infrastructure" && r.resolved && r.resolved.length)
    el.append(h("div", {class: "subh"}, "IPs associados, clique para investigar"),
      h("div", {class: "chips"}, r.resolved.map(ip => h("button", {class: "pivot", onclick: () => investigate(ip)}, ip))));
  if (sec.key === "threat" && r.mitre && r.mitre.length)
    el.append(h("div", {class: "subh"}, "Técnicas MITRE ATT&CK reportadas pelas fontes"),
      h("div", {class: "chips"}, r.mitre.map(t => h("span", {class: "mitre"}, h("b", null, t.id), ` ${t.name || ""}${t.tactic ? " · " + t.tactic : ""}`))));
  const cov = coverage(sec.coverage); if (cov) el.append(cov);
  return el;
}
function confBadge(level) {
  return h("span", {class: `conf conf-${(level || "sem").replace(" ", "-")}`}, level || "sem dados");
}
function renderAssessment(b, n) {
  const a = b.assessment, hist = a.historical || {items: [], relevant: false};
  const el = h("section", {class: "topic assess"}, h("span", {class: "dot", "aria-hidden": "true"}, n),
    h("h3", null, a.title || "Ghostint Intelligence Assessment"),
    h("p", {class: "sub"}, "A conclusão primeiro: o que o indicador parece ser, quanto confiar nisso e o que fazer."));
  el.append(h("div", {class: "tri"},
    h("div", {class: "tri-box"}, h("span", null, "Reputação do indicador"),
      h("b", {class: `c-${a.level}`}, a.score == null ? "sem dados" : `${a.score}/100`), h("small", null, LEVEL[a.level])),
    h("div", {class: "tri-box"}, h("span", null, "Confiança da avaliação"), h("b", null, confBadge(a.confidence)), h("small", null, a.confidence_basis)),
    h("div", {class: "tri-box"}, h("span", null, "Sinais históricos"),
      h("b", {class: hist.relevant ? "c-medium" : "c-unknown"}, hist.relevant ? "Relevantes" : hist.items.length ? "Pontuais" : "Nenhum"),
      h("small", null, `${hist.items.length} registro(s) nas fontes`))));
  if ((a.level === "low" || a.level === "unknown") && hist.relevant)
    el.append(h("p", {class: "callout"}, h("b", null, "Atenção: "), "a reputação atual é baixa, mas há registros históricos relevantes nas fontes."));
  el.append(h("dl", {class: "assess-grid"}, h("dt", null, "Síntese das fontes"), h("dd", null, a.recommendation)));
  if (hist.items.length) el.append(h("div", {class: "subh"}, "Sinais históricos encontrados"),
    h("ul", {class: "plain tight"}, hist.items.map(x => h("li", null, x.text, " ", h("span", {class: "src2"}, `[${x.source}${x.date ? ", " + brDate(x.date, false) : ""}]`)))));
  if ((a.confidence_factors || []).length) el.append(h("div", {class: "subh"}, "Por que esta confiança"),
    h("ul", {class: "factors"}, a.confidence_factors.map(x => h("li", {class: x.ok ? "ok" : "warn"}, x.text))));
  if (a.breakdown && a.breakdown.length) el.append(h("p", {class: "cov"}, h("b", null, "Cálculo da reputação: "),
    a.breakdown.map(x => `${x.provider} risco ${x.risk} (peso ${x.weight})`).join(" · ") + ". Média ponderada com piso de 80% do maior risco."));
  el.append(h("div", {class: "subh"}, "Limitações"), h("ul", {class: "plain"}, a.limitations.map(x => h("li", null, x))));
  return el;
}
function renderTimeline(b) {
  if (!b.timeline.length) return null;
  return h("details", {class: "more", open: true}, h("summary", null, `Linha do tempo completa (${b.timeline.length} ${plural(b.timeline.length, "evento", "eventos")}, horário de Brasília)`),
    h("ol", {class: "tl"}, b.timeline.map(e => h("li", null, h("time", {datetime: e.date}, brDate(e.date)),
      h("div", null, e.text, " ", h("span", {class: "src2"}, `[${e.source}]`))))));
}
function renderSteps(b) {
  return h("section", {class: "card"},
    h("p", {class: "eyebrow"}, "Investigation Paths"),
    h("p", {class: "muted"}, "Opções de investigação. Não são recomendações nem fatos: a decisão é do analista."),
    h("div", {class: "stack"}, b.next_steps.map(st =>
      h("div", {class: "step"},
        h("header", null, h("span", {class: "kind"}, st.kind), h("h4", null, st.title)),
        h("p", null, st.detail),
        st.links && st.links.length ? h("div", {class: "links"}, st.links.map(l => safeUrl(l.url) && h("a", {href: l.url, target: "_blank", rel: "noopener noreferrer"}, l.label))) : null,
        (st.queries || []).map(q => h("details", {class: "q"},
          h("summary", null, `${q.label} (${q.language})`), h("pre", null, q.text),
          h("button", {class: "btn ghost small", onclick: () => copy(q.text)}, "Copiar consulta")))))));
}
function renderProvider(p) {
  const vk = p.verdict || (p.status === "ok" ? "unknown" : "none");
  const label = p.verdict ? VERDICT[p.verdict] : (STATUS[p.status] || p.status);
  const card = h("div", {class: "prov"},
    h("header", null, h("h3", null, p.provider),
      h("span", {class: `chip v-${p.status === "error" || p.status === "no_key" ? "unknown" : vk}`}, label + (p.risk != null ? ` · ${p.risk}` : ""))));
  if (p.error) card.append(h("p", {class: "bad"}, p.error));
  const entries = Object.entries(p.summary || {});
  if (entries.length) card.append(h("dl", {class: "kv"}, entries.map(([k, v]) => [h("dt", null, k), h("dd", null, String(v))])));
  const link = safeUrl(p.link);
  if (link) card.append(h("p", null, h("a", {href: link, target: "_blank", rel: "noopener noreferrer"}, "Abrir na fonte")));
  return card;
}
const ORDER = ["history", "discovery", "infrastructure", "threat"];
function renderSummaryCard(r) {
  const b = r.briefing;
  const box = h("section", {class: "card summary-end"}, h("h2", null, icon("shield"), "Resumo executivo"));
  let ul = null;
  for (const line of b.executive_summary) {
    if (line.startsWith("• ")) {
      const txt = line.slice(2), i = txt.lastIndexOf(" [");
      if (!ul) { ul = h("ul", {class: "bul"}); box.append(ul); }
      ul.append(h("li", null, h("div", null, i > 0 ? txt.slice(0, i) : txt, i > 0 ? h("small", null, txt.slice(i + 2, -1)) : null)));
    } else { ul = null; box.append(h("p", null, line)); }
  }
  box.append(h("div", {class: "actions"},
    h("button", {class: "btn ghost", onclick: () => copy((b.executive_summary_safe || b.executive_summary).join("\n"))}, "Copiar resumo executivo"),
    h("button", {class: "btn ghost", onclick: () => copy(b.topics_text || "")}, "Copiar os 5 tópicos"),
    h("button", {class: "btn ghost", onclick: () => copy(r.summary_text)}, "Copiar resumo para ticket")));
  return box;
}
function renderBriefing(r) {
  const b = r.briefing, by = Object.fromEntries(b.sections.map(x => [x.key, x])), out = [];
  const topics = [renderAssessment(b, 1)];
  ORDER.forEach((k, i) => {
    const t = renderTopic(by[k], i + 1, r);
    if (k === "history") { const tl = renderTimeline(b); if (tl) t.append(tl); }
    topics.push(t);
  });
  out.push(h("article", {class: "card dossier"},
    h("div", {class: "legendbar"},
      h("span", {class: "stage"}, "Leitura: conclusão, histórico, evidências"),
      h("span", null, h("span", {class: "badge fato"}, "Fato"), " informação retornada por uma fonte, com origem e data"),
      h("span", null, h("span", {class: "badge hipotese"}, "Hipótese"), " inferência do Ghostint, não confirmada")),
    h("div", {class: "rail"}, topics)));
  out.push(renderSteps(b));
  out.push(h("details", {class: "fold"}, h("summary", null, "Dados originais por fonte"),
    h("div", {class: "provs"}, r.providers.map(renderProvider))));
  out.push(renderSummaryCard(r));
  return out;
}

function switchView(k, r) {
  STATE.view = k;
  const view = $("#view"); if (!view || !STATE.current) return;
  $$(".tab").forEach(t => t.setAttribute("aria-selected", String(t.dataset.view === k)));
  view.replaceChildren(...(k === "detail" ? renderBriefing(STATE.current) : renderSummary(STATE.current)));
  if (r !== false) view.scrollIntoView({block: "start", behavior: "smooth"});
}
function miniTopic(sec, i, r, b) {
  const el = h("section", {class: "card mini"}, h("header", null, h("span", {class: "dot", "aria-hidden": "true"}, i), h("h3", null, sec.title)));
  const keyFacts = sec.facts.filter(f => f.key).slice(0, 2);
  const items = [...keyFacts.map(renderFact)];
  if (!items.length && sec.hypotheses.length) items.push(renderHyp(sec.hypotheses[0]));
  if (items.length) el.append(h("ul", {class: "items"}, items));
  else el.append(h("p", {class: "note"}, sec.empty_note || "Sem registros nas fontes consultadas."));
  if (sec.key === "history" && b.timeline.length) {
    el.append(h("div", {class: "subh"}, "Cronologia recente"),
      h("ol", {class: "tl compact"}, b.timeline.slice(-3).map(e => h("li", null, h("time", {datetime: e.date}, brDate(e.date)),
        h("div", null, e.text, " ", h("span", {class: "src2"}, `[${e.source}]`))))));
  }
  const hidden = sec.facts.length - keyFacts.length + (sec.hypotheses.length > (keyFacts.length ? 0 : 1) ? sec.hypotheses.length : 0);
  if (hidden > 0 || (sec.key === "history" && b.timeline.length > 3))
    el.append(h("button", {class: "link", type: "button", onclick: () => switchView("detail")}, "Ver tudo no Detalhado"));
  return el;
}
function renderSummary(r) {
  const b = r.briefing, a = b.assessment, by = Object.fromEntries(b.sections.map(x => [x.key, x]));
  const hist = a.historical || {items: [], relevant: false};
  const concl = h("section", {class: "card concl"},
    h("p", {class: "eyebrow"}, "1 · Síntese das evidências"),
    h("p", {class: "concl-text"}, a.recommendation));
  if ((a.level === "low" || a.level === "unknown") && hist.relevant)
    concl.append(h("p", {class: "callout"}, h("b", null, "Atenção: "), "a reputação atual é baixa, mas há registros históricos relevantes nas fontes."));
  const steps = h("section", {class: "card mini wide"},
    h("header", null, h("h3", null, "Caminhos de investigação")),
    h("ul", {class: "mini-steps"}, b.next_steps.slice(0, 3).map(st => h("li", null, h("span", {class: "kind"}, st.kind), st.title))),
    b.next_steps.length > 3 ? h("button", {class: "link", type: "button", onclick: () => switchView("detail")}, `Ver todos (${b.next_steps.length}) e consultas prontas no Detalhado`) : null);
  return [concl,
    h("div", {class: "mini-grid"}, ORDER.map((k, i) => miniTopic(by[k], i + 2, r, b)), steps),
    h("p", {class: "fine"}, "Fato = informação devolvida por uma fonte, sempre com origem e data. Hipótese = inferência do Ghostint, não confirmada. A aba Detalhado traz todas as evidências, dados originais e o resumo executivo.")];
}

function renderResult(r) {
  STATE.current = r;
  const out = $("#out"); if (!out) return;
  out.replaceChildren();
  const rep = r.repeat || {};
  const tags = [h("span", {class: "tag"}, r.type + (r.subtype ? ` · ${r.subtype}` : ""))];
  if (rep.count) tags.push(h("span", {class: "tag warn", title: `Primeira vez: ${brDate(rep.first_seen)}`}, `IOC repetido: já consultado ${rep.count}×`));
  if (r.cached) tags.push(h("span", {class: "tag", title: "Reaproveitado para poupar cota das APIs"}, `Resultado de ${brDate(r.cached_from)}`));
  tags.push(h("span", {class: "tag", title: "Horário de Brasília"}, `Consulta: ${brDate(r.created_at)}`));

  const scale = h("div", {class: "scale"}, h("i"), h("i"), h("i"), h("i"), h("b"));
  if (r.score != null) $("b", scale).style.left = `${r.score}%`;
  const menu = h("details", {class: "menu"}, h("summary", {class: "btn ghost"}, "Mais ações ▾"),
    h("div", {class: "menu-pop"},
      h("button", {type: "button", onclick: () => investigate(r.ioc, true)}, "Reconsultar agora"),
      r.id ? h("a", {href: `#/graph/${r.id}`}, "Ver grafo de relações") : null,
      r.id ? h("a", {href: `#/report/${r.id}`}, "Relatório detalhado") : null,
      h("a", {href: `/api/history/${r.id}/export?format=md`, download: true}, "Baixar briefing (.md)"),
      h("a", {href: `/api/history/${r.id}/export?format=json`, download: true}, "Baixar JSON")));
  out.append(h("article", {class: "card"},
    h("div", {class: "ioc-head"}, h("span", {class: "ioc-val"}, r.ioc), tags),
    h("div", {class: "scorebox"},
      h("div", null, h("p", {class: "eyebrow"}, "Reputação do indicador"),
        h("div", {class: "row-end"}, h("div", {class: `num c-${r.level}`}, r.score == null ? "n/d" : r.score, h("small", null, r.score == null ? "" : " /100")),
          h("div", {class: `lvl c-${r.level}`}, LEVEL[r.level]))),
      r.briefing ? h("div", null, h("p", {class: "eyebrow"}, "Confiança da avaliação"), h("div", {class: "big-conf"}, confBadge(r.briefing.assessment.confidence))) : null,
      r.briefing ? h("div", null, h("p", {class: "eyebrow"}, "Sinais históricos"),
        h("div", {class: `big-conf ${r.briefing.assessment.historical.relevant ? "c-medium" : "c-unknown"}`},
          r.briefing.assessment.historical.relevant ? "Relevantes" : r.briefing.assessment.historical.items.length ? "Pontuais" : "Nenhum")) : null),
    r.score != null ? [scale, h("div", {class: "ticks"}, h("span", null, "Baixo"), h("span", null, "Médio"), h("span", null, "Alto"), h("span", null, "Crítico"))] : null,
    h("div", {class: "actions"},
      h("button", {class: "btn ghost", onclick: () => copy(r.summary_text)}, "Copiar resumo para ticket"),
      h("button", {class: "btn ghost", onclick: () => copy(r.defanged)}, "Copiar IOC (defang)"),
      menu)));

  if (r.briefing) {
    const tabs = h("div", {class: "tabs", role: "tablist", "aria-label": "Nível de detalhe"},
      [["summary", "Resumo", "o essencial"], ["detail", "Detalhado", "todas as evidências"]].map(([k, l, d]) =>
        h("button", {class: "tab", type: "button", role: "tab", "data-view": k, "aria-selected": String(STATE.view === k), onclick: () => switchView(k, false)}, l, h("small", null, d))));
    out.append(tabs, h("div", {id: "view", class: "view", role: "tabpanel"}));
    switchView(STATE.view, false);
  } else out.append(h("section", {class: "card"},
    h("p", {class: "note"}, "Esta consulta é de uma versão anterior e não tem briefing. Clique em “Reconsultar agora” para gerá-lo."),
    h("p", null, r.recommendation), h("div", {class: "provs"}, r.providers.map(renderProvider))));
}
function renderBulk(items) {
  const out = $("#out"); out.replaceChildren();
  const tbody = h("tbody", null, items.map(it => it.ok
    ? h("tr", {class: "click", tabindex: "0", onclick: () => renderResult(it.result), onkeydown: e => { if (e.key === "Enter") renderResult(it.result); }},
        h("td", {class: "mono"}, it.result.ioc), h("td", null, it.result.type),
        h("td", null, pill(it.result.score, it.result.level)), h("td", null, LEVEL[it.result.level]),
        h("td", null, it.result.repeat.count ? `${it.result.repeat.count}×` : ""))
    : h("tr", null, h("td", {class: "mono"}, it.input), h("td", {colspan: "4", class: "c-critical"}, it.error))));
  out.append(h("div", {class: "card"}, h("h2", null, `${items.length} IOCs consultados, clique numa linha para ver o briefing`),
    h("table", null, h("thead", null, h("tr", null, ["IOC", "Tipo", "Score", "Nível", "Repetido"].map(t => h("th", null, t)))), tbody)));
}

/* ---------- IOCs extraídos (de texto colado ou de notícia): o analista escolhe o que consultar ---------- */
function iocPicker(iocs, note) {
  const box = h("div", {class: "picker"});
  if (note) box.append(h("p", {class: "fine"}, note));
  if (!iocs.length) { box.append(h("p", {class: "muted"}, "Nenhum IOC encontrado neste texto.")); return box; }
  const rows = iocs.map(x => {
    const cb = h("input", {type: "checkbox", checked: true, "aria-label": `Selecionar ${x.defanged}`});
    return {x, cb, el: h("li", null, cb, h("span", {class: "tag"}, x.type), h("span", {class: "mono pv"}, x.value),
      x.count > 1 ? h("small", {class: "muted"}, `${x.count}×`) : null,
      h("button", {class: "btn ghost small", type: "button", onclick: () => investigate(x.value)}, "Investigar"))};
  });
  const sel = () => rows.filter(r => r.cb.checked).map(r => r.x);
  const go = h("button", {class: "btn small", type: "button", onclick: () => investigateMany(sel().slice(0, 50).map(x => x.value))});
  const cp = h("button", {class: "btn ghost small", type: "button", onclick: () => copy(sel().map(x => x.defanged).join("\n"))}, "Copiar selecionados (defang)");
  const upd = () => { const n = sel().length; go.textContent = `Investigar selecionados (${Math.min(n, 50)})`; go.disabled = !n; cp.disabled = !n; };
  rows.forEach(r => r.cb.addEventListener("change", upd)); upd();
  box.append(h("ul", {class: "pick"}, rows.map(r => r.el)), h("div", {class: "actions tight"}, go, cp),
    h("p", {class: "fine"}, "Extração automática por padrões: revise antes de consultar. Nada foi enviado às fontes de reputação ainda. Domínios de grandes empresas e dos veículos são ignorados."));
  return box;
}
async function investigateMany(vals) {
  if (!vals.length) return;
  if (route().def.path !== "") { location.hash = "#/"; await sleep(30); }
  const ta = $("#q"); if (ta) ta.value = vals.join("\n");
  await run(vals, false);
  window.scrollTo({top: 0, behavior: "smooth"});
}

/* ---------- página: investigação (inicial) ---------- */
function pageDashboard(page) {
  const ta = h("textarea", {id: "q", rows: "1", spellcheck: "false", autofocus: true, "aria-label": "IOC a investigar",
    placeholder: "Search IP, Hash, Domain or URL…  (um por linha para vários; defang como hxxp e [.] funciona)"});
  const go = h("button", {class: "btn", id: "go"}, "Consultar");
  const force = h("input", {type: "checkbox", id: "force"});
  const resize = () => { ta.style.height = "auto"; ta.style.height = Math.min(ta.scrollHeight, 180) + "px"; };
  ta.addEventListener("input", resize);
  ta.addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); } });
  go.addEventListener("click", submit);

  const hq = h("input", {type: "search", id: "hq", placeholder: "Filtrar histórico", "aria-label": "Filtrar histórico"});
  let ht; hq.addEventListener("input", () => { clearTimeout(ht); ht = setTimeout(loadRecent, 250); });

  const exTa = h("textarea", {id: "exq", rows: "5", spellcheck: "false", maxlength: "200000", "aria-label": "Texto para extrair IOCs",
    placeholder: "Cole um relatório, e-mail ou notícia. O Ghostint lista os IOCs encontrados (hxxp e [.] também funcionam) e você escolhe o que consultar."});
  const exOut = h("div", {id: "exOut"});
  const exBtn = h("button", {class: "btn ghost small", type: "button", onclick: async () => {
    const text = exTa.value.trim(); if (!text) return;
    exBtn.disabled = true;
    try { exOut.replaceChildren(iocPicker((await post("/api/extract", {text})).iocs)); }
    catch (e) { exOut.replaceChildren(h("p", {class: "bad"}, e.message)); }
    finally { exBtn.disabled = false; }
  }}, "Extrair IOCs");

  page.append(
    h("section", {class: "search"},
      h("div", {class: "search-row"},
        h("div", {class: "search-box"}, h("span", {class: "prompt", "aria-hidden": "true"}, ">_"), ta,
          h("div", {class: "hint"}, h("small", null, "UNIVERSAL IOC SEARCH"), h("kbd", null, "CTRL + K"))),
        go),
      h("div", {class: "opts"}, h("label", null, force, "Ignorar consulta recente (forçar nova)"),
        h("span", null, "Enter consulta, Shift+Enter nova linha")),
      h("details", {class: "extract"}, h("summary", null, "Tenho um texto ou relatório: extrair os IOCs dele"),
        exTa, h("div", {class: "actions tight"}, exBtn), exOut)),
    h("div", {class: "dash"},
      h("section", {id: "out", "aria-live": "polite"}),
      h("aside", {class: "aside"},
        h("div", null, h("p", {class: "eyebrow"}, "Overview"), h("div", {class: "stats3", id: "stats"})),
        h("div", null, h("p", {class: "eyebrow"}, "Recent investigations"),
          h("div", {class: "hist-tools"}, hq, h("a", {class: "btn ghost small", href: "/api/history.csv", download: true}, "CSV")),
          h("ul", {class: "recent", id: "recent"}), h("div", {id: "recentMore"})))));
  if (STATE.current) renderResult(STATE.current); else renderRadar($("#out"));
  loadRecent(); loadStats();
}
const CAT_PRIO = {ransomware: 0, exploit: 1, breach: 2, apt: 3, malware: 4, phishing: 5, ddos: 6, other: 7};
function topNews(items, n = 3) {
  const recent = items.filter(x => x.date && Date.now() - Date.parse(x.date) < 3 * 864e5);
  const pool = (recent.length >= n ? recent : items).slice().sort((a, b) => (CAT_PRIO[a.category] - CAT_PRIO[b.category]) || ((b.date || "") > (a.date || "") ? 1 : -1));
  const seen = new Set(), pick = [];
  for (const it of pool) if (!seen.has(it.category) && pick.length < n) { seen.add(it.category); pick.push(it); }
  for (const it of pool) if (pick.length < n && !pick.includes(it)) pick.push(it);
  return pick.sort((a, b) => (b.date || "") > (a.date || "") ? 1 : -1);
}
/* Faixa discreta na página inicial: só 3 manchetes; o painel completo fica em "Ataques recentes". */
async function renderRadar(box) {
  const wrap = h("section", {class: "card radar"}, h("div", {class: "radar-head"},
    h("p", {class: "eyebrow"}, "Radar · ataques em destaque"), h("a", {href: "#/ataques", class: "link"}, "Ver todos →")));
  box.replaceChildren(wrap);
  try {
    const d = await api("/api/news");
    if (STATE.current || !box.isConnected) return;
    wrap.append(h("div", {class: "radar-list"}, topNews(d.items).map(it => {
      const link = safeUrl(it.link);
      return h("article", {class: `radar-item cat-${it.category}`},
        h("span", {class: "ctag"}, it.category_label),
        h("h3", null, link ? h("a", {href: link, target: "_blank", rel: "noopener noreferrer"}, it.title) : it.title),
        h("div", {class: "meta"}, join([it.source, it.date ? brDate(it.date) : "sem data", it.iocs && it.iocs.length ? `${it.iocs.length} IOC(s) citado(s)` : null])));
    })));
  } catch {
    wrap.append(h("p", {class: "muted"}, "Radar indisponível agora. A investigação funciona normalmente."));
  }
}
async function submit() {
  const ta = $("#q"); if (!ta) return;
  const lines = [...new Set(ta.value.split(/\r?\n/).map(x => x.trim()).filter(Boolean))];
  if (!lines.length) return;
  await run(lines, $("#force").checked);
}
async function investigate(value, force = false) {
  if (route().def.path !== "") { location.hash = "#/"; await sleep(30); }
  const ta = $("#q"); if (ta) ta.value = value;
  await run([value], force);
  window.scrollTo({top: 0, behavior: "smooth"});
}
async function run(lines, force) {
  const btn = $("#go"), out = $("#out"); if (!btn || !out) return;
  btn.disabled = true; btn.textContent = "Consultando…";
  out.replaceChildren(h("div", {class: "card empty"}, `Consultando ${lines.length > 1 ? lines.length + " IOCs" : "as fontes"}…`));
  try {
    if (lines.length === 1) renderResult(await post("/api/enrich", {ioc: lines[0], force}));
    else renderBulk(await post("/api/bulk", {iocs: lines, force}));
  } catch (e) {
    out.replaceChildren(h("div", {class: "card err"}, e.message));
  } finally {
    btn.disabled = false; btn.textContent = "Consultar";
    loadRecent(); loadStats();
  }
}
async function loadRecent() {
  const ul = $("#recent"); if (!ul) return;
  const q = ($("#hq") || {value: ""}).value.trim();
  const more = $("#recentMore");
  try {
    const rows = await api("/api/history?limit=30" + (q ? "&q=" + encodeURIComponent(q) : ""));
    ul.replaceChildren(); more.replaceChildren();
    ul.classList.toggle("expanded", !!STATE.recentAll);
    if (!rows.length) ul.append(h("li", {class: "empty"}, q ? "Nada encontrado." : "O histórico aparece aqui."));
    const LIMIT = 5, vis = STATE.recentAll || q ? rows : rows.slice(0, LIMIT);
    for (const r of vis) {
      ul.append(h("li", {tabindex: "0", onclick: () => openLookup(r.id), onkeydown: e => { if (e.key === "Enter") openLookup(r.id); }},
        h("span", {class: "ico", "aria-hidden": "true"}, TYPE_CODE[r.ioc_type] || "?"),
        h("div", {class: "min0"}, h("div", {class: "v", title: r.ioc}, r.ioc), h("div", {class: "w"}, `${r.ioc_type} · ${brDate(r.created_at)}`)),
        h("span", {class: `verdict c-${r.level}`, title: `${VERDICT_LEVEL[r.level] || r.level}${r.confidence ? ", confiança " + r.confidence : ""}`}, LEVEL[r.level] || r.level),
        h("button", {class: "x", title: "Apagar do histórico", "aria-label": "Apagar do histórico", onclick: async e => {
          e.stopPropagation();
          if (confirm("Apagar esta consulta do histórico?")) { await api(`/api/history/${r.id}`, {method: "DELETE"}); loadRecent(); loadStats(); }
        }}, "×")));
    }
    if (!q && rows.length > LIMIT)
      more.append(h("button", {class: "link", type: "button", onclick: () => { STATE.recentAll = !STATE.recentAll; loadRecent(); }},
        STATE.recentAll ? "Mostrar só as 5 mais recentes" : `Ver anteriores (${rows.length - LIMIT})`));
  } catch { /* offline: o status do topo já avisa */ }
}
async function openLookup(id) {
  try { renderResult(await api(`/api/history/${id}`)); window.scrollTo({top: 0, behavior: "smooth"}); }
  catch (e) { toast(e.message); }
}
async function loadStats() {
  const box = $("#stats"); if (!box) return;
  try {
    const st = await api("/api/stats"); STATE.stats = st;
    const bad = (st.by_level.critical || 0) + (st.by_level.high || 0);
    const ready = STATE.providers.filter(p => p.enabled && (!p.needs_key || p.configured)).length;
    const total = STATE.providers.filter(p => p.enabled).length;
    box.replaceChildren(
      h("div", {class: "stat q"}, h("span", null, "Consultas"), h("b", null, st.total)),
      h("div", {class: "stat m"}, h("span", null, "Sinais fortes"), h("b", null, bad)),
      h("div", {class: "stat p"}, h("span", null, "Fontes disponíveis"), h("b", null, String(ready).padStart(2, "0"), h("small", null, ` /${String(total).padStart(2, "0")}`))));
    $("div.stat.p", box).title = `${ready} de ${total} fontes integradas estão prontas para consulta. Não é o número de fontes que retornaram dados numa investigação.`;
  } catch { /* ignore */ }
}

/* ---------- página: grafo de relações ---------- */
const GTYPES = {
  ip: {label: "IP", color: "#A78BFA", code: "IP"}, domain: {label: "Domínio", color: "#67E8C7", code: "DN"},
  url: {label: "URL", color: "#38BDF8", code: "URL"}, hash: {label: "Hash", color: "#FBBF24", code: "#"},
  asn: {label: "ASN", color: "#94A3B8", code: "AS"}, registrar: {label: "Registrar", color: "#CBD5E1", code: "RG"},
  malware: {label: "Malware", color: "#F87171", code: "MW"}, actor: {label: "Ator/grupo", color: "#F472B6", code: "AT"},
  technique: {label: "Técnica MITRE", color: "#FB923C", code: "TT"},
};
const INVESTIGABLE = new Set(["ip", "domain", "url", "hash"]);

async function pageGraph(page, arg) {
  const sel = h("select", {id: "gsel", "aria-label": "Escolher investigação"});
  const info = h("p", {class: "muted"});
  const legend = h("div", {class: "legend-types", role: "group", "aria-label": "Filtrar tipos de nó"});
  const holder = h("div", {class: "graph-page"});
  page.append(h("div", {class: "graph-page"},
    h("div", {class: "card"}, h("p", {class: "eyebrow"}, "IOC Relationship Graph"),
      h("p", {class: "muted"}, "Cada ligação vem de uma fonte e mostra quem a informou. Ligação marcada como análise local foi derivada do próprio IOC, sem consulta externa."),
      h("div", {class: "graph-bar"}, sel, info)),
    legend, holder));

  let rows = [];
  try { rows = await api("/api/history?limit=100"); } catch { /* ignore */ }
  const wanted = arg ? Number(arg) : (STATE.current && STATE.current.id);
  if (wanted && !rows.some(r => r.id === wanted)) rows.unshift({id: wanted, ioc: (STATE.current && STATE.current.ioc) || `consulta ${wanted}`, level: "unknown", created_at: ""});
  if (!rows.length) { holder.append(h("div", {class: "card empty"}, h("p", null, h("b", null, "Nenhuma investigação ainda.")), h("p", null, "Consulte um IOC na página Investigação para ver o grafo."))); sel.hidden = true; return; }
  for (const r of rows) sel.append(h("option", {value: r.id, selected: r.id === wanted}, `${r.ioc.length > 60 ? r.ioc.slice(0, 57) + "…" : r.ioc}  ·  ${LEVEL[r.level] || ""}${r.created_at ? "  ·  " + brDate(r.created_at) : ""}`));
  const load = async id => {
    holder.replaceChildren(h("div", {class: "card empty"}, "Carregando…"));
    try {
      const r = (STATE.current && STATE.current.id === id) ? STATE.current : await api(`/api/history/${id}`);
      if (!r.graph) { holder.replaceChildren(h("div", {class: "card empty"}, h("p", null, h("b", null, "Esta consulta é de uma versão anterior e não tem grafo.")), h("p", null, "Reconsulte o IOC com “Ignorar consulta recente” marcado para gerá-lo."))); legend.replaceChildren(); info.textContent = ""; return; }
      drawGraph(r, holder, legend, info);
    } catch (e) { holder.replaceChildren(h("div", {class: "card err"}, e.message)); }
  };
  sel.addEventListener("change", () => { history.replaceState(null, "", `#/graph/${sel.value}`); load(Number(sel.value)); });
  load(Number(sel.value));
}

function drawGraph(r, holder, legend, info) {
  const g = r.graph;
  const nodes = g.nodes.map((n, i) => ({...n, x: 0, y: 0, vx: 0, vy: 0, fixed: false, hidden: false, i}));
  const byId = Object.fromEntries(nodes.map(n => [n.id, n]));
  const edges = g.edges.map(e => ({...e, A: byId[e.a], B: byId[e.b]})).filter(e => e.A && e.B);
  const hiddenTypes = new Set();
  let selected = null, alpha = 1, raf = 0, view = {x: 0, y: 0, k: 1};

  info.textContent = `${nodes.length} ${plural(nodes.length, "nó", "nós")}, ${edges.length} ${plural(edges.length, "relação", "relações")}` +
    (g.truncated ? `, ${g.truncated} ${plural(g.truncated, "nó omitido", "nós omitidos")} pelo limite de exibição` : "");

  // layout inicial: anéis por distância até a raiz
  const depth = {[g.root]: 0}, q = [g.root], adj = {};
  edges.forEach(e => { (adj[e.a] = adj[e.a] || []).push(e.b); (adj[e.b] = adj[e.b] || []).push(e.a); });
  while (q.length) { const c = q.shift(); for (const nx of adj[c] || []) if (!(nx in depth)) { depth[nx] = depth[c] + 1; q.push(nx); } }
  const ring = {};
  nodes.forEach(n => { const d = depth[n.id] ?? 3; (ring[d] = ring[d] || []).push(n); });
  for (const [d, list] of Object.entries(ring)) list.forEach((n, i) => {
    const a = (i / list.length) * Math.PI * 2 + Number(d), rad = Number(d) * 150;
    n.x = Math.cos(a) * rad; n.y = Math.sin(a) * rad;
  });

  const svg = s("svg", {role: "img", "aria-label": `Grafo de relações de ${r.ioc}`, tabindex: "-1"});
  const defs = s("defs", null, s("marker", {id: "arr", viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "7", markerHeight: "7", orient: "auto-start-reverse"},
    s("path", {d: "M0 0L10 5L0 10z", fill: "#94A3B8"})));
  const vp = s("g"), gE = s("g"), gL = s("g"), gN = s("g");
  vp.append(gE, gL, gN); svg.append(defs, vp);

  const radius = n => n.root ? 24 : 16;
  edges.forEach(e => {
    e.el = s("line", {class: "g-edge", "marker-end": "url(#arr)"});
    e.lb = s("text", {class: "g-elabel"}, e.label); e.lb.setAttribute("visibility", "hidden");
    gE.append(e.el); gL.append(e.lb);
  });
  nodes.forEach(n => {
    const t = GTYPES[n.type] || {color: "#94A3B8", code: "?", label: n.type};
    const label = n.label.length > 26 ? n.label.slice(0, 25) + "…" : n.label;
    n.el = s("g", {class: "g-node", tabindex: "0", role: "button", "aria-label": `${t.label} ${n.label}`},
      s("title", null, `${t.label}: ${n.label}`),
      s("circle", {class: "body", r: radius(n), fill: t.color}),
      s("text", {class: "glyph"}, t.code),
      s("text", {class: "lbl", y: radius(n) + 14}, label));
    if (n.root) n.el.querySelector("circle").setAttribute("stroke-width", "4");
    gN.append(n.el);
    let moved = false, sx = 0, sy = 0;
    n.el.addEventListener("pointerdown", ev => {
      ev.stopPropagation(); n.el.setPointerCapture(ev.pointerId); n.fixed = true; moved = false; sx = ev.clientX; sy = ev.clientY;
    });
    n.el.addEventListener("pointermove", ev => {
      if (!n.fixed || !n.el.hasPointerCapture(ev.pointerId)) return;
      if (Math.abs(ev.clientX - sx) + Math.abs(ev.clientY - sy) > 4) moved = true;
      if (moved) { const p = toGraph(ev.clientX, ev.clientY); n.x = p.x; n.y = p.y; n.vx = n.vy = 0; kick(0.25); }
    });
    n.el.addEventListener("pointerup", ev => { n.fixed = false; n.el.releasePointerCapture(ev.pointerId); if (!moved) select(n); });
    n.el.addEventListener("keydown", ev => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); select(n); } });
  });

  const canvas = h("div", {class: "canvas"}, svg,
    h("div", {class: "tools"},
      h("button", {title: "Aproximar", "aria-label": "Aproximar", onclick: () => zoomBy(1.25)}, "+"),
      h("button", {title: "Afastar", "aria-label": "Afastar", onclick: () => zoomBy(0.8)}, "−"),
      h("button", {title: "Ajustar à tela", "aria-label": "Ajustar à tela", onclick: fit}, "⤢")),
    h("div", {class: "hintbox"}, "Arraste os nós, role para zoom, arraste o fundo para mover"));
  const detail = h("aside", {class: "card detail", "aria-live": "polite"});
  holder.replaceChildren(h("div", {class: "graph-grid"}, canvas, detail));

  // legenda/filtros por tipo (só tipos presentes)
  legend.replaceChildren(...[...new Set(nodes.map(n => n.type))].map(type => {
    const t = GTYPES[type] || {label: type, color: "#94A3B8"};
    const b = h("button", {type: "button", "aria-pressed": "true", onclick: () => {
      if (hiddenTypes.has(type)) hiddenTypes.delete(type); else hiddenTypes.add(type);
      b.setAttribute("aria-pressed", String(!hiddenTypes.has(type))); applyVisibility();
    }}, h("i"), `${t.label} (${nodes.filter(n => n.type === type).length})`);
    b.firstChild.style.background = t.color;
    return b;
  }));

  function applyVisibility() {
    nodes.forEach(n => { n.hidden = !n.root && hiddenTypes.has(n.type); n.el.setAttribute("visibility", n.hidden ? "hidden" : "visible"); });
    edges.forEach(e => { const v = !e.A.hidden && !e.B.hidden; e.el.setAttribute("visibility", v ? "visible" : "hidden"); e.vis = v; });
    paintLabels(); kick(0.3);
  }
  function paintLabels() {
    const few = edges.length <= 12;
    edges.forEach(e => {
      const hl = selected && (e.A === selected || e.B === selected);
      e.lb.setAttribute("visibility", e.vis !== false && (few || hl) ? "visible" : "hidden");
      e.el.classList.toggle("hl", !!hl);
      e.el.classList.toggle("dim", !!selected && !hl);
      e.lb.classList.toggle("dim", !!selected && !hl);
    });
    nodes.forEach(n => {
      const near = !selected || n === selected || edges.some(e => (e.A === selected && e.B === n) || (e.B === selected && e.A === n));
      n.el.classList.toggle("dim", !near); n.el.classList.toggle("sel", n === selected);
    });
  }

  function toGraph(cx, cy) {
    const rect = svg.getBoundingClientRect();
    return {x: (cx - rect.left - view.x) / view.k, y: (cy - rect.top - view.y) / view.k};
  }
  function applyView() { vp.setAttribute("transform", `translate(${view.x} ${view.y}) scale(${view.k})`); }
  function zoomAt(f, cx, cy) {
    const rect = svg.getBoundingClientRect(), px = cx - rect.left, py = cy - rect.top;
    const k = Math.min(3, Math.max(0.25, view.k * f)), r = k / view.k;
    view.x = px - (px - view.x) * r; view.y = py - (py - view.y) * r; view.k = k; applyView();
  }
  function zoomBy(f) { const rect = svg.getBoundingClientRect(); zoomAt(f, rect.left + rect.width / 2, rect.top + rect.height / 2); }
  function fit() {
    const vis = nodes.filter(n => !n.hidden); if (!vis.length) return;
    const rect = svg.getBoundingClientRect();
    const x0 = Math.min(...vis.map(n => n.x)) - 50, x1 = Math.max(...vis.map(n => n.x)) + 50;
    const y0 = Math.min(...vis.map(n => n.y)) - 40, y1 = Math.max(...vis.map(n => n.y)) + 60;
    const k = Math.min(1.4, rect.width / (x1 - x0), rect.height / (y1 - y0));
    view = {k, x: rect.width / 2 - ((x0 + x1) / 2) * k, y: rect.height / 2 - ((y0 + y1) / 2) * k}; applyView();
  }
  svg.addEventListener("wheel", ev => { ev.preventDefault(); zoomAt(ev.deltaY < 0 ? 1.12 : 0.89, ev.clientX, ev.clientY); }, {passive: false});
  let pan = null;
  svg.addEventListener("pointerdown", ev => { pan = {x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y, moved: false}; svg.setPointerCapture(ev.pointerId); svg.classList.add("panning"); });
  svg.addEventListener("pointermove", ev => {
    if (!pan) return;
    const dx = ev.clientX - pan.x, dy = ev.clientY - pan.y;
    if (Math.abs(dx) + Math.abs(dy) > 3) pan.moved = true;
    view.x = pan.vx + dx; view.y = pan.vy + dy; applyView();
  });
  svg.addEventListener("pointerup", ev => {
    if (pan && !pan.moved) select(null);
    pan = null; svg.classList.remove("panning"); try { svg.releasePointerCapture(ev.pointerId); } catch { /* ignore */ }
  });

  // simulação de forças (repulsão, molas, gravidade), com resfriamento
  function step() {
    const vis = nodes.filter(n => !n.hidden);
    for (let i = 0; i < vis.length; i++) for (let j = i + 1; j < vis.length; j++) {
      const a = vis[i], b = vis[j]; let dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy || 0.01;
      if (d2 > 160000) continue;
      const f = 5200 / d2, d = Math.sqrt(d2); dx /= d; dy /= d;
      a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
    }
    for (const e of edges) {
      if (e.A.hidden || e.B.hidden) continue;
      let dx = e.B.x - e.A.x, dy = e.B.y - e.A.y; const d = Math.sqrt(dx * dx + dy * dy) || 0.01, f = (d - 130) * 0.02;
      dx /= d; dy /= d; e.A.vx += dx * f; e.A.vy += dy * f; e.B.vx -= dx * f; e.B.vy -= dy * f;
    }
    for (const n of vis) {
      n.vx -= n.x * 0.006; n.vy -= n.y * 0.006;
      if (!n.fixed) { n.x += n.vx * alpha; n.y += n.vy * alpha; }
      n.vx *= 0.82; n.vy *= 0.82;
    }
    alpha *= 0.985;
  }
  function paint() {
    for (const n of nodes) n.el.setAttribute("transform", `translate(${n.x.toFixed(1)} ${n.y.toFixed(1)})`);
    for (const e of edges) {
      const dx = e.B.x - e.A.x, dy = e.B.y - e.A.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      const ux = dx / d, uy = dy / d, ra = radius(e.A) + 1, rb = radius(e.B) + 4;
      e.el.setAttribute("x1", (e.A.x + ux * ra).toFixed(1)); e.el.setAttribute("y1", (e.A.y + uy * ra).toFixed(1));
      e.el.setAttribute("x2", (e.B.x - ux * rb).toFixed(1)); e.el.setAttribute("y2", (e.B.y - uy * rb).toFixed(1));
      e.lb.setAttribute("x", ((e.A.x + e.B.x) / 2).toFixed(1)); e.lb.setAttribute("y", ((e.A.y + e.B.y) / 2 - 4).toFixed(1));
    }
  }
  function loop() {
    raf = 0;
    if (!svg.isConnected) return;
    step(); paint();
    if (alpha > 0.03) raf = requestAnimationFrame(loop);
  }
  function kick(a = 1) { alpha = Math.max(alpha, a); if (!raf) raf = requestAnimationFrame(loop); }

  function select(n) {
    selected = n; paintLabels(); renderDetail();
  }
  function renderDetail() {
    detail.replaceChildren();
    if (!selected) {
      detail.append(h("h3", null, "Detalhes"), h("p", {class: "muted"}, "Clique num nó para ver as ligações e as fontes de cada uma."),
        h("div", {class: "subh"}, "Todos os nós"),
        h("div", {class: "node-list stack"}, nodes.map(n => h("button", {class: "btn ghost small", onclick: () => select(n)},
          `${(GTYPES[n.type] || {}).label || n.type}: ${n.label.length > 34 ? n.label.slice(0, 33) + "…" : n.label}`))));
      return;
    }
    const n = selected, t = GTYPES[n.type] || {label: n.type};
    detail.append(h("h3", null, t.label + (n.root ? " (IOC investigado)" : "")), h("p", {class: "val"}, n.value));
    if (n.root && n.score != null) detail.append(h("p", null, "Score ", h("b", {class: `c-${n.level}`}, `${n.score}/100`), ` (${(LEVEL[n.level] || "").toLowerCase()})`));
    const links = edges.filter(e => e.A === n || e.B === n);
    detail.append(h("div", {class: "subh"}, `Ligações (${links.length})`));
    detail.append(links.length ? h("ul", null, links.map(e => {
      const other = e.A === n ? e.B : e.A, out = e.A === n;
      return h("li", null, `${out ? "" : "← "}${e.label}${out ? " →" : ""} `, h("b", null, other.label.length > 40 ? other.label.slice(0, 39) + "…" : other.label),
        h("small", null, join([`Fonte: ${e.sources.join(", ")}`, e.date ? brDate(e.date) : null])));
    })) : h("p", {class: "muted"}, "Sem ligações."));
    const acts = [];
    if (INVESTIGABLE.has(n.type) && !n.root) acts.push(h("button", {class: "btn small", onclick: () => investigate(n.value)}, "Investigar este IOC"));
    if (INVESTIGABLE.has(n.type)) acts.push(h("button", {class: "btn ghost small", onclick: () => copy(defang(n.value))}, "Copiar (defang)"));
    if (n.type === "technique" && /^T\d{4}(\.\d{3})?$/.test(n.value)) acts.push(h("a", {class: "btn ghost small", href: `https://attack.mitre.org/techniques/${n.value.replace(".", "/")}/`, target: "_blank", rel: "noopener noreferrer"}, "Abrir no MITRE"));
    acts.push(h("button", {class: "btn ghost small", onclick: () => select(null)}, "Limpar seleção"));
    detail.append(h("div", {class: "actions"}, acts));
  }

  applyView(); applyVisibility(); renderDetail();
  for (let i = 0; i < 260; i++) step();   // pré-aquece para já abrir estabilizado
  paint(); fit(); alpha = 0.05; kick(0.05);
  window.addEventListener("resize", fit, {once: true});
}

/* ---------- página: fontes ---------- */
async function pageSources(page) {
  let list = [];
  try { list = await api("/api/providers"); STATE.providers = list; } catch (e) { page.append(h("div", {class: "card err"}, e.message)); return; }
  const on = list.filter(p => p.enabled);
  const ready = on.filter(p => !p.needs_key || p.configured);
  page.append(
    h("div", {class: "summary-line"},
      h("span", {class: "tag"}, `${ready.length} de ${on.length} fontes prontas`),
      h("span", {class: "tag"}, "Esta página mostra só o status. Chaves ficam no arquivo .env e nunca aparecem aqui.")),
    h("div", {class: "srcgrid"}, list.map(p => {
      const state = !p.enabled ? ["disabled", "Desativada"] : !p.needs_key ? ["ready", "Pronta, sem chave"]
        : p.configured ? ["ready", "Chave configurada"] : (p.hint || "").toLowerCase().includes("opcional") || p.name === "GreyNoise" || p.name === "urlscan.io"
          ? ["optional", "Chave opcional"] : ["missing", "Sem chave"];
      return h("article", {class: "card src-card"},
        h("header", null, h("h3", null, p.name), h("span", {class: `state ${state[0]}`}, state[1])),
        h("div", {class: "row"}, p.supports.map(t => h("span", {class: "tag"}, t))),
        p.note ? h("p", null, p.note) : null,
        p.env_var ? h("p", null, "Variável no .env: ", h("code", null, p.env_var)) : null,
        p.signup && safeUrl(p.signup) ? h("p", null, h("a", {href: p.signup, target: "_blank", rel: "noopener noreferrer"}, "Obter chave gratuita")) : null,
        !p.configured && p.needs_key && p.hint ? h("p", null, p.hint) : null);
    })));
}

/* ---------- página: ataques recentes (painel completo) ---------- */
const stamp = iso => iso ? `atualizado em ${brDate(iso)}` : "";
function pageAtaques(page) { renderPulse(page); }
async function renderPulse(box, refresh = false) {
  box.replaceChildren(h("div", {class: "card empty"}, "Carregando o painel de ameaças…"));
  let d;
  try { d = await api("/api/news" + (refresh ? "?refresh=1" : "")); }
  catch (e) {
    if (!box.isConnected) return;
    box.replaceChildren(h("div", {class: "card empty"}, h("p", null, h("b", null, "Painel de ameaças indisponível.")), h("p", {class: "muted"}, e.message),
      h("p", {class: "muted"}, "Você ainda pode investigar IOCs normalmente na página Investigação.")));
    return;
  }
  if (!box.isConnected) return;
  const okSrc = d.sources.filter(x => x.ok).length;
  let filter = null, shown = 12;
  const list = h("div", {class: "news-grid"}), more = h("button", {class: "btn ghost", onclick: () => { shown += 12; draw(); }}, "Mostrar mais");
  const catBox = h("div", {class: "cats"});
  const draw = () => {
    const items = d.items.filter(x => !filter || x.category === filter);
    list.replaceChildren(...items.slice(0, shown).map(newsCard));
    if (!items.length) list.append(h("p", {class: "muted"}, "Nenhum item nesta categoria."));
    more.hidden = items.length <= shown;
    catBox.replaceChildren(...d.categories.map(c => h("button", {type: "button", class: `cat cat-${c.key}`, "aria-pressed": String(filter === c.key), onclick: () => { filter = filter === c.key ? null : c.key; shown = 12; draw(); }},
      h("span", {class: "cat-name"}, c.label), h("span", {class: "cat-bar"}, h("i", {style: {width: `${Math.max(6, (c.count / d.categories[0].count) * 100)}%`}})), h("b", null, c.count))));
  };
  const days = [...Array(14)].map((_, i) => { const k = new Date(Date.now() - (13 - i) * 864e5).toISOString().slice(0, 10); return [k, d.per_day[k] || 0]; });
  const maxd = Math.max(1, ...days.map(x => x[1]));
  const last24 = d.items.filter(x => x.date && Date.now() - Date.parse(x.date) < 864e5).length;
  const withIocs = d.items.filter(x => x.iocs && x.iocs.length).length;
  box.replaceChildren(h("section", {class: "pulse"},
    h("div", {class: "pulse-head"},
      h("div", null, h("p", {class: "eyebrow"}, "Threat pulse"), h("h2", null, "Últimos ataques cibernéticos relevantes no planeta"),
        h("p", {class: "muted"}, `${stamp(d.fetched_at)}${d.cached ? ", em cache" : ""}${d.stale ? ", dados anteriores (as fontes não responderam agora)" : ""}`)),
      h("button", {class: "btn ghost small", onclick: () => renderPulse(box, true)}, icon("refresh"), "Atualizar")),
    h("div", {class: "stats3 wide"},
      h("div", {class: "stat q"}, h("span", null, "Notícias selecionadas"), h("b", null, d.items.length)),
      h("div", {class: "stat m"}, h("span", null, "Últimas 24 horas"), h("b", null, last24)),
      h("div", {class: "stat p"}, h("span", null, "Citam IOCs na manchete"), h("b", null, withIocs))),
    h("div", {class: "pulse-charts"},
      h("div", {class: "card"}, h("p", {class: "eyebrow"}, "Atividade por dia, últimos 14 dias"),
        h("div", {class: "daybars", role: "img", "aria-label": "Notícias de incidentes por dia"}, days.map(([k, n]) =>
          h("div", {class: "dayb", title: `${brDate(k)}: ${n}`}, h("i", {style: {height: `${(n / maxd) * 100}%`}}), h("span", null, k.slice(8) + "-" + k.slice(5, 7)))))),
      h("div", {class: "card"}, h("p", {class: "eyebrow"}, "Por categoria (clique para filtrar)"), catBox)),
    list, h("div", {class: "actions"}, more),
    h("p", {class: "fine"}, "Manchetes de veículos de terceiros, escolhidas e etiquetadas automaticamente por palavras-chave. Não são fatos verificados pelo Ghostint: confirme na fonte. ",
      `${okSrc} de ${d.sources.length} veículos responderam. `,
      d.dropped ? `${d.dropped} itens foram descartados por não parecerem incidentes. ` : "",
      d.sources.filter(x => !x.ok).length ? `Sem resposta: ${d.sources.filter(x => !x.ok).map(x => x.name).join(", ")}.` : "")));
  draw();
}
function newsCard(it) {
  const link = safeUrl(it.link);
  const slot = h("div", {class: "news-article"});
  const btn = h("button", {class: "btn ghost small", type: "button", title: "Baixa o texto do artigo no veículo (nenhum IOC é consultado) e lista os indicadores citados"}, "Ler artigo e extrair IOCs");
  btn.addEventListener("click", async () => {
    btn.disabled = true; btn.textContent = "Lendo o artigo…";
    try {
      const r = await api(`/api/news/${it.id}/iocs`);
      slot.replaceChildren(iocPicker(r.iocs, `Lidos ${r.chars.toLocaleString("pt-BR")} caracteres do artigo em ${r.source}.`));
      btn.remove();
    } catch (e) { slot.replaceChildren(h("p", {class: "bad"}, e.message)); btn.disabled = false; btn.textContent = "Tentar de novo"; }
  });
  const iocs = it.iocs || [];
  return h("article", {class: `news cat-${it.category}`},
    h("span", {class: "ctag"}, it.category_label),
    h("h3", null, link ? h("a", {href: link, target: "_blank", rel: "noopener noreferrer"}, it.title) : it.title),
    it.summary ? h("p", null, it.summary) : null,
    iocs.length ? h("div", {class: "news-iocs"}, h("small", null, "IOCs na manchete: "), iocs.slice(0, 4).map(x =>
      h("button", {class: "pivot", type: "button", title: "Investigar este IOC", onclick: () => investigate(x.value)}, x.value))) : null,
    h("div", {class: "meta"}, join([it.source, it.date ? `${brDate(it.date)}` : "sem data"])),
    it.id ? h("div", {class: "actions tight"}, btn) : null, slot);
}

/* ---------- página: últimas CVEs ---------- */
const SEV_CLASS = {CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low"};
const SEV_PT = {CRITICAL: "Crítica", HIGH: "Alta", MEDIUM: "Média", LOW: "Baixa"};
async function pageCves(page) {
  let days = 7, sev = new Set(), onlyKev = false, q = "", sort = "date", shown = 40, data = null;
  const body = h("div"), info = h("p", {class: "muted"});
  const daysSel = h("select", {"aria-label": "Período"}, [3, 7, 14].map(n => h("option", {value: n, selected: n === days}, `Últimos ${n} dias`)));
  const sortSel = h("select", {"aria-label": "Ordenar"}, h("option", {value: "date"}, "Mais recentes"), h("option", {value: "score"}, "Maior CVSS"));
  const search = h("input", {type: "search", placeholder: "Filtrar por CVE ou texto", "aria-label": "Filtrar CVEs"});
  const chips = h("div", {class: "legend-types flt", role: "group", "aria-label": "Filtrar por severidade"});
  for (const k of ["CRITICAL", "HIGH", "MEDIUM", "LOW"]) {
    const b = h("button", {type: "button", "aria-pressed": "false", onclick: () => { sev.has(k) ? sev.delete(k) : sev.add(k); b.setAttribute("aria-pressed", String(sev.has(k))); shown = 40; draw(); }},
      h("i", {class: `dotc l-${SEV_CLASS[k]}`}), SEV_PT[k]);
    chips.append(b);
  }
  const kevBox = h("input", {type: "checkbox"}); kevBox.addEventListener("change", () => { onlyKev = kevBox.checked; shown = 40; draw(); });
  let t; search.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { q = search.value.trim().toLowerCase(); shown = 40; draw(); }, 200); });
  sortSel.addEventListener("change", () => { sort = sortSel.value; draw(); });
  daysSel.addEventListener("change", () => { days = Number(daysSel.value); load(); });
  page.append(h("div", {class: "graph-page"},
    h("div", {class: "card"}, h("p", {class: "eyebrow"}, "Últimas CVEs publicadas"),
      h("p", {class: "muted"}, "Dados do NVD (NIST) cruzados com o catálogo KEV da CISA, que lista vulnerabilidades com exploração ativa confirmada. A nota é a do NVD, quando já existe; CVEs muito novas podem estar sem nota."),
      h("div", {class: "graph-bar"}, daysSel, sortSel, search, h("label", {class: "inl"}, kevBox, "Só exploradas (KEV)"), info)),
    chips, body));

  async function load() {
    body.replaceChildren(h("div", {class: "card empty"}, "Consultando NVD e CISA KEV…"));
    try { data = await api(`/api/cves?days=${days}`); draw(); }
    catch (e) { body.replaceChildren(h("div", {class: "card err"}, e.message)); info.textContent = ""; }
  }
  function draw() {
    if (!data) return;
    let items = data.items.filter(x => (!sev.size || sev.has(x.severity)) && (!onlyKev || x.kev) &&
      (!q || x.id.toLowerCase().includes(q) || x.description.toLowerCase().includes(q) || (x.kev && (x.kev.vendor + " " + x.kev.product).toLowerCase().includes(q))));
    if (sort === "score") items = [...items].sort((a, b) => (b.score ?? -1) - (a.score ?? -1));
    info.textContent = `${items.length} de ${data.items.length} CVEs, ${stamp(data.fetched_at)}${data.truncated ? ", lista truncada pelo limite da fonte" : ""}`;
    const kevHead = data.kev_recent.length ? h("div", {class: "card"}, h("p", {class: "eyebrow"}, "Adicionadas recentemente ao catálogo KEV (exploração ativa)"),
      data.kev_error ? h("p", {class: "muted"}, `KEV parcial: ${data.kev_error}`) : null,
      h("ul", {class: "kev-list"}, data.kev_recent.map(k => h("li", null, h("a", {href: `https://nvd.nist.gov/vuln/detail/${k.id}`, target: "_blank", rel: "noopener noreferrer", class: "mono"}, k.id),
        ` ${k.vendor} ${k.product}`, k.ransomware ? h("span", {class: "badge ransom"}, "usada em ransomware") : null,
        h("small", null, `incluída em ${brDate(k.added, false)}${k.due ? ", prazo CISA " + brDate(k.due, false) : ""}`))))) : null;
    const more = h("button", {class: "btn ghost", hidden: items.length <= shown, onclick: () => { shown += 40; draw(); }}, "Mostrar mais");
    body.replaceChildren(kevHead, h("div", {class: "cve-list"}, items.slice(0, shown).map(cveRow)), h("div", {class: "actions"}, more));
    if (!items.length) body.append(h("div", {class: "card empty"}, "Nenhuma CVE com esses filtros."));
  }
  load();
}
function cveRow(c) {
  const lvl = SEV_CLASS[c.severity] || "unknown";
  return h("article", {class: `cve sev-${lvl}`},
    h("div", {class: "cve-top"},
      h("a", {class: "mono cve-id", href: `https://nvd.nist.gov/vuln/detail/${c.id}`, target: "_blank", rel: "noopener noreferrer"}, c.id),
      c.score != null ? h("span", {class: `pill l-${lvl}`, title: c.cvss_version || ""}, c.score.toFixed(1)) : h("span", {class: "tag"}, "sem nota ainda"),
      c.severity ? h("span", {class: `c-${lvl}`}, SEV_PT[c.severity]) : null,
      c.kev ? h("span", {class: "badge kev", title: `CISA KEV: ${c.kev.name}`}, "EXPLORADA (KEV)") : null,
      c.kev && c.kev.ransomware ? h("span", {class: "badge ransom"}, "ransomware") : null,
      h("span", {class: "grow"}), h("time", {class: "muted", datetime: c.published}, brDate(c.published))),
    h("p", null, c.description || "Sem descrição em inglês."),
    c.kev ? h("p", {class: "meta"}, `${c.kev.vendor} ${c.kev.product}. Ação exigida pela CISA: ${c.kev.action || "n/d"}`) : null,
    h("div", {class: "actions tight"}, h("button", {class: "btn ghost small", onclick: () => copy(c.id)}, "Copiar ID")));
}

/* ---------- página: relatório detalhado ---------- */
async function pageReport(page, arg) {
  const id = Number(arg);
  let r;
  try { r = (STATE.current && STATE.current.id === id) ? STATE.current : await api(`/api/history/${id}`); }
  catch (e) { page.append(h("div", {class: "card err"}, e.message)); return; }
  const b = r.briefing;
  const tools = h("div", {class: "actions noprint"},
    h("a", {class: "btn ghost", href: "#/"}, "Voltar"),
    h("button", {class: "btn", onclick: () => window.print()}, "Imprimir ou salvar em PDF"),
    h("a", {class: "btn ghost", href: `/api/history/${id}/export?format=md`, download: true}, "Baixar .md"),
    b ? h("button", {class: "btn ghost", onclick: () => copy(b.topics_text || "")}, "Copiar os 5 tópicos") : null);
  if (!b) { page.append(tools, h("div", {class: "card empty"}, "Consulta antiga, sem briefing. Reconsulte o IOC para gerar o relatório.")); return; }
  const a = b.assessment, g = r.graph || {nodes: [], edges: []};
  const D = t => r.ioc ? String(t).split(r.ioc).join(r.defanged) : String(t);   // no relatório o IOC sai sempre com defang
  const names = Object.fromEntries(g.nodes.map(n => [n.id, INVESTIGABLE.has(n.type) ? defang(n.label) : n.label]));
  const T = (head, rows) => h("table", {class: "rt"}, h("thead", null, h("tr", null, head.map(x => h("th", null, x)))), h("tbody", null, rows.map(row => h("tr", null, row.map(c => h("td", null, c))))));
  const sec = (title, ...kids) => h("section", {class: "rsec"}, h("h2", null, title), ...kids);
  const by = Object.fromEntries(b.sections.map(x => [x.key, x]));
  const factList = f => h("ul", {class: "rl"}, f.map(x => h("li", null, h("b", null, "[FATO] "), D(x.text), " ", h("em", null, `${x.source}, ${x.date ? brDate(x.date) : "sem data na fonte"}`))));
  const hypList = hs => h("ul", {class: "rl"}, hs.map(x => h("li", null, h("b", null, `[HIPÓTESE, confiança ${x.confidence}] `), x.text, " ", h("em", null, `base: ${x.basis.join(", ")}`))));
  const topic = (k, n) => sec(`${n}. ${by[k].title}`, h("p", {class: "muted"}, by[k].subtitle),
    by[k].facts.length ? factList(by[k].facts) : null, by[k].hypotheses.length ? hypList(by[k].hypotheses) : null,
    by[k].empty_note ? h("p", null, by[k].empty_note) : null, coverage(by[k].coverage));
  page.append(tools, h("article", {class: "report"},
    h("header", {class: "rhead"}, h("p", {class: "eyebrow"}, "Ghostint, relatório detalhado de investigação"), h("h1", null, r.defanged),
      h("p", {class: "muted"}, "IOC apresentado com defang para compartilhamento seguro.")),
    T(["Campo", "Valor"], [["Tipo", r.type + (r.subtype ? ` (${r.subtype})` : "")], ["Consulta (Brasília)", brDate(r.created_at)],
      ["Reputação do indicador", a.score == null ? "sem dados" : `${a.score}/100, ${LEVEL[a.level].toLowerCase()}`], ["Confiança da avaliação", a.confidence],
      ["Sinais históricos", a.historical.relevant ? "relevantes" : a.historical.items.length ? "pontuais" : "nenhum"],
      ["Consultas anteriores do mesmo IOC", (r.repeat && r.repeat.count) ? `${r.repeat.count}, primeira em ${brDate(r.repeat.first_seen)}` : "nenhuma"]]),
    sec(`1. ${a.title || "Ghostint Intelligence Assessment"}`,
      h("p", null, h("b", null, "Síntese das fontes: "), a.recommendation),
      a.historical.items.length ? [h("h3", null, "Sinais históricos"), h("ul", {class: "rl"}, a.historical.items.map(x => h("li", null, x.text, " ", h("em", null, `${x.source}${x.date ? ", " + brDate(x.date, false) : ""}`))))] : h("p", null, "Nenhum registro histórico encontrado nas fontes consultadas."),
      h("h3", null, "Base da confiança"), h("ul", {class: "rl"}, a.confidence_factors.map(x => h("li", null, (x.ok ? "[ok] " : "[atenção] ") + x.text))),
      h("h3", null, "Cálculo da reputação"), a.breakdown.length ? T(["Fonte", "Risco", "Peso"], a.breakdown.map(x => [x.provider, x.risk, x.weight])) : h("p", null, "Nenhuma fonte opinou."),
      h("p", {class: "muted"}, "Média ponderada pelos pesos, com piso de 80% do maior risco individual (fontes ruidosas como OTX não puxam o piso) e teto de 15 para serviços legítimos conhecidos."),
      h("h3", null, "Limitações"), h("ul", {class: "rl"}, a.limitations.map(x => h("li", null, x)))),
    topic("history", 2),
    b.timeline.length ? sec("Linha do tempo (todas as fontes, horário de Brasília)", T(["Data", "Evento", "Fonte"], b.timeline.map(e => [brDate(e.date), D(e.text), e.source]))) : null,
    topic("discovery", 3), topic("infrastructure", 4), topic("threat", 5),
    r.mitre && r.mitre.length ? sec("Técnicas MITRE ATT&CK reportadas", T(["ID", "Técnica", "Tática"], r.mitre.map(t => [t.id, t.name || "", t.tactic || ""]))) : null,
    g.edges.length ? sec("Relações entre indicadores", T(["De", "Relação", "Para", "Fonte", "Data"], g.edges.map(e => [names[e.a] || e.a, e.label, names[e.b] || e.b, e.sources.join(", "), e.date ? brDate(e.date) : ""]))) : null,
    sec("Dados originais por fonte", T(["Fonte", "Status", "Resultado"], r.providers.filter(p => p.status !== "skipped").map(p =>
      [p.provider, p.verdict ? VERDICT[p.verdict] : (STATUS[p.status] || p.status), p.error || D(Object.entries(p.summary || {}).map(([k, v]) => `${k}: ${v}`).join("; "))]))),
    sec("Caminhos de investigação", h("ul", {class: "rl"}, b.next_steps.map(st => h("li", null, h("b", null, `${st.title}. `), st.detail,
      (st.queries || []).map(q => h("pre", null, `// ${q.label} (${q.language})\n${q.text}`))))) ),
    sec("Resumo executivo", (b.executive_summary_safe || b.executive_summary).map(p => h("p", null, p)))));
}

/* ---------- inicialização ---------- */
async function boot() {
  $("#menuBtn").append(icon("menu")); $("#gear").append(icon("gear"));
  $("#menuBtn").addEventListener("click", toggleMenu);
  $("#scrim").addEventListener("click", closeMenu);
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") closeMenu();
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (route().def.path !== "") location.hash = "#/";
      setTimeout(() => { const q = $("#q"); if (q) { q.focus(); q.select(); } }, 30);
    }
  });
  document.addEventListener("click", e => $$("details.menu[open]").forEach(d => { if (!d.contains(e.target)) d.open = false; }));
  window.addEventListener("hashchange", go);

  const st = $("#status");
  try {
    const [, prov, caps] = await Promise.all([api("/api/stats"), api("/api/providers"), api("/api/capabilities")]);
    STATE.providers = prov; STATE.caps = caps;
    st.className = "status on"; st.lastChild.textContent = "SYSTEM ONLINE";
  } catch {
    st.className = "status off"; st.lastChild.textContent = "OFFLINE";
  }
  go();
}
boot();
