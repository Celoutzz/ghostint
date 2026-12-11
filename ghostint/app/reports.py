"""Exportação: relatório em Markdown, resumo de uma linha (para tickets) e CSV do histórico."""
import csv
import io
import re

from .fmt import br

LEVEL_PT = {"critical": "Crítico", "high": "Alto", "medium": "Médio", "low": "Baixo", "unknown": "Sem dados"}
STATUS_PT = {"ok": "ok", "not_found": "sem registro", "error": "erro", "no_key": "sem chave", "skipped": "ignorada"}


_MD = re.compile(r"([\\`*_\[\]<>!|#])")


def _md(v) -> str:
    """Texto vindo de fontes externas entra no .md como TEXTO: sem virar link, imagem, HTML ou título quando o arquivo
    for aberto num visualizador de Markdown (uma imagem remota, por exemplo, avisaria quem controla o servidor)."""
    return _MD.sub(r"\\\1", str(v if v is not None else ""))


def _url(u) -> str:
    return u if isinstance(u, str) and re.match(r"^https?://[^\s)<>]+$", u) else ""


def summary_line(r: dict) -> str:
    """Uma linha pronta para colar em ticket/chat do SOC (IOC com defang)."""
    score = "sem dados" if r["score"] is None else f"{r['score']}/100"
    srcs = "; ".join(
        f"{p['provider']}: {p.get('verdict') or STATUS_PT.get(p['status'], p['status'])}"
        for p in r["providers"] if p["status"] != "skipped"
    )
    return f"{r['defanged']} ({r['type']}) | risco {score} [{LEVEL_PT[r['level']]}] | {srcs} | {r['recommendation']}"


def _src(f: dict) -> str:
    bits = [f.get("source", "")]
    if f.get("date"):
        bits.append(br(f["date"]))
    out = f"_{_md(', '.join(b for b in bits if b))}_"
    return f"{out} ([fonte]({_url(f.get('link'))}))" if _url(f.get("link")) else out


def to_markdown(r: dict) -> str:
    score = "sem dados" if r["score"] is None else f"{r['score']}/100"
    b = r.get("briefing")
    lines = [
        "# Ghostint — briefing de IOC", "",
        f"- **IOC:** `{r['defanged']}`",
        f"- **Tipo:** {r['type']}" + (f" ({r['subtype']})" if r.get("subtype") else ""),
        f"- **Consulta (Brasília):** {br(r['created_at'])}",
        f"- **Score de risco:** {score} — {LEVEL_PT[r['level']]}",
    ]
    rep = r.get("repeat") or {}
    if rep.get("count"):
        lines.append(f"- **IOC repetido:** já consultado {rep['count']}x (primeira vez em {br(rep['first_seen'])})")
    lines += ["", "> **FATO** = informação retornada por uma fonte, com origem e data. "
                  "**HIPÓTESE** = inferência do Ghostint, não confirmada, com base e confiança indicadas.", ""]

    if b:
        a_ = b["assessment"]
        rep_ = f"{a_['reputation']['score']}/100, {LEVEL_PT[a_['level']]}" if a_["reputation"]["score"] is not None else "sem dados"
        lines += [f"## 1. {a_.get('title', 'Ghostint Intelligence Assessment')}", "",
                  f"- **Reputação do indicador:** {rep_}",
                  f"- **Confiança da avaliação:** {a_['confidence']} ({a_['confidence_basis']})",
                  f"- **Síntese das fontes:** {a_['recommendation']}"]
        for x in a_.get("confidence_factors", []):
            lines.append(f"  - {'[ok]' if x['ok'] else '[atenção]'} {_md(x['text'])}")
        h_ = a_.get("historical") or {}
        if h_.get("items"):
            lines.append(f"- **Sinais históricos ({'relevantes' if h_['relevant'] else 'pontuais'}):**")
            for x in h_["items"]:
                lines.append(f"  - {_md(x['text'])} _{_md(x['source'])}{', ' + br(x['date']) if x.get('date') else ''}_")
        else:
            lines.append("- **Sinais históricos:** nenhum registro histórico encontrado nas fontes consultadas.")
        for x in a_.get("breakdown", []):
            lines.append(f"- Contribuição de {_md(x['provider'])}: risco {x['risk']} (peso {x['weight']})")
        lines += ["", "**Limitações**", ""] + [f"- {_md(x)}" for x in a_["limitations"]] + [""]
        by = {s_["key"]: s_ for s_ in b["sections"]}
        order = ["history", "discovery", "infrastructure", "threat"]
        for i, key in enumerate(order, 2):
            sec = by[key]
            lines += [f"## {i}. {sec['title']}", f"_{_md(sec['subtitle'])}_", ""]
            for f in sec["facts"]:
                lines.append(f"- **[FATO]** {_md(f['text'])} — {_src(f)}")
            for h in sec["hypotheses"]:
                lines.append(f"- **[HIPÓTESE · confiança {h['confidence']}]** {_md(h['text'])} — _base: {_md(', '.join(h['basis']))}_")
            if sec.get("empty_note"):
                lines.append(f"- {_md(sec['empty_note'])}")
            lines.append("")
            if key == "history" and b["timeline"]:
                lines += ["### Linha do tempo (todas as fontes, horário de Brasília)", "", "| Data | Evento | Fonte |", "|---|---|---|"]
                for e in b["timeline"]:
                    lines.append(f"| {br(e['date'])} | {_md(e['text'])} | {_md(e['source'])} |")
                lines.append("")
        g = r.get("graph") or {}
        if g.get("edges"):
            names = {n["id"]: n["label"] for n in g["nodes"]}
            lines += ["## Relações entre indicadores", "", "| De | Relação | Para | Fonte | Data |", "|---|---|---|---|---|"]
            for e in g["edges"]:
                lines.append(f"| {_md(names.get(e['a'], e['a']))} | {_md(e['label'])} | {_md(names.get(e['b'], e['b']))} | {_md(', '.join(e['sources']))} | {br(e.get('date') or '')} |")
            lines.append("")
        lines += ["## Investigation Paths", ""]
        for st in b["next_steps"]:
            lines.append(f"- **{_md(st['title'])}** — {_md(st['detail'])}")
            for l in st.get("links", []):
                if _url(l.get("url")):
                    lines.append(f"  - [{_md(l['label'])}]({l['url']})")
            for q in st.get("queries", []):
                lines += ["", f"  _{q['label']}_", "", f"  ```{'kusto' if q['language'] == 'KQL' else ''}"] + \
                         [f"  {ln}" for ln in q["text"].splitlines()] + ["  ```"]
        lines += ["", "## Resumo executivo", ""] + [p_ + "\n" for p_ in b.get("executive_summary_safe") or b["executive_summary"]]
    else:
        lines += [f"- **Síntese das fontes:** {r['recommendation']}", ""]

    lines += ["## Dados originais por fonte", ""]
    for p in r["providers"]:
        if p["status"] == "skipped":
            continue
        head = f"### {_md(p['provider'])} — {_md(p.get('verdict') or STATUS_PT.get(p['status'], p['status']))}"
        if p.get("risk") is not None:
            head += f" (risco {p['risk']})"
        lines += [head, ""]
        if p.get("error"):
            lines.append(f"- Erro: {_md(p['error'])}")
        for k, v in (p.get("summary") or {}).items():
            lines.append(f"- {_md(k)}: {_md(v)}")
        if _url(p.get("link")):
            lines.append(f"- [Abrir na fonte]({p['link']})")
        lines.append("")
    if r.get("mitre"):
        lines += ["## MITRE ATT&CK", ""]
        for t in r["mitre"]:
            lines.append(f"- {t.get('tactic') or 'tática n/d'} ({t.get('tactic_id') or '-'}): {_md(t['id'])} — {_md(t.get('name'))}")
        lines.append("")
    if r.get("resolved"):
        lines += ["## IPs associados", ""] + [f"- `{ip.replace('.', '[.]')}`" for ip in r["resolved"]] + [""]
    return "\n".join(lines)


def _safe_cell(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s  # evita injeção de fórmula no Excel


def history_csv(rows: list) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "data_utc", "ioc", "tipo", "score", "nivel"])
    for r in rows:
        w.writerow([r["id"], r["created_at"], _safe_cell(r["ioc"]), r["ioc_type"], r["score"] if r["score"] is not None else "", r["level"]])
    return "\ufeff" + buf.getvalue()
