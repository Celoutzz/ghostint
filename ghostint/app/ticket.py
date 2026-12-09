"""Resumo para ticket: texto corrido, em português, para encerrar ou encaminhar um alerta.

Regra de formatação pedida: sem travessões e sem símbolos. O único trecho com símbolos é o IOC
em formato defanged, que precisa continuar neutralizado para não virar link clicável.
"""
import re
from datetime import datetime, timezone

from .fmt import data_extenso, extenso

TYPE_PT = {"ip": "endereço IP", "domain": "domínio", "url": "URL", "hash": "hash de arquivo"}
LEVEL_PT = {"critical": "crítico", "high": "alto", "medium": "médio", "low": "baixo", "unknown": "sem dados"}
_URL = re.compile(r"https?://\S+", re.I)


def plain(text: str) -> str:
    """Deixa só letras, números, espaço, ponto e vírgula. Frases quebradas por ; : viram vírgula."""
    t = _URL.sub("uma URL relacionada", text or "")
    t = t.replace("%", " por cento").replace("&", " e ")
    t = re.sub(r"[;:]", ",", t)
    t = re.sub(r"[^\w\s.,]", " ", t, flags=re.UNICODE).replace("_", " ")
    t = re.sub(r"\s+([.,])", r"\1", t)
    t = re.sub(r"([.,])\1+", r"\1", t)
    t = re.sub(r"\s+", " ", t).strip(" ,")
    return t


def _sentence(t: str) -> str:
    t = plain(t)
    if not t:
        return ""
    return t if t.endswith(".") else t + "."


def _lower_first(t: str) -> str:
    return t[:1].lower() + t[1:] if len(t) > 1 and t[1].islower() else t


def build(r: dict, now: datetime = None) -> str:
    now = now or datetime.now(timezone.utc)
    b = r.get("briefing") or {}
    ioc = r["defanged"]
    SENT = "\u0000IOC\u0000"  # protege o IOC defanged da limpeza
    provs = [p for p in r["providers"] if p["status"] != "skipped"]
    answered = [p for p in provs if p["status"] in ("ok", "not_found")]
    with_data = [p for p in provs if p["status"] == "ok"]
    unavailable = [p["provider"] for p in provs if p["status"] in ("error", "no_key")]

    paras = [f"Em {extenso(now)}, o indicador {SENT}, do tipo {TYPE_PT.get(r['type'], r['type'])}, foi analisado no Ghostint "
             f"com consulta a {len(answered)} fonte{'s' if len(answered) != 1 else ''} de inteligência de ameaças."]
    rep = r.get("repeat") or {}
    if rep.get("count"):
        paras[0] += f" O indicador já havia sido consultado {rep['count']} vez{'es' if rep['count'] != 1 else ''} antes, desde {data_extenso(rep.get('first_seen') or '')}."

    if r["score"] is None:
        paras.append("Nenhuma fonte emitiu opinião de risco, portanto não há base para classificar o indicador.")
    else:
        paras.append(f"O risco calculado foi {r['score']} de 100, classificado como {LEVEL_PT[r['level']]}.")

    facts = []
    seen = set()
    for sec in b.get("sections", []):
        for f in sec["facts"]:
            if f.get("key") and f["source"] not in seen and sec["key"] in ("discovery", "threat", "infrastructure"):
                seen.add(f["source"])
                facts.append(f)
    if facts:
        parts = []
        for f in facts[:4]:
            when = f" em {data_extenso(f['date'])}" if f.get("date") else ""
            parts.append(f"Segundo {plain(f['source'])}{when}, {_lower_first(plain(f['text']))}".rstrip(".") + ".")
        paras.append("Principais achados. " + " ".join(parts))
    else:
        paras.append("Nenhuma fonte retornou registros sobre o indicador, portanto não há vestígios a reportar.")

    order = {"threat": 0, "discovery": 1, "infrastructure": 2, "history": 3}
    hyps = [h for s in sorted(b.get("sections", []), key=lambda s: order.get(s["key"], 9)) for h in s["hypotheses"]][:2]
    if hyps:
        paras.append("Como hipótese, ainda não confirmada, " + " Também como hipótese, ".join(
            _lower_first(plain(h["text"])).rstrip(".") + "." for h in hyps))

    level = r["level"]
    if level in ("critical", "high"):
        concl = ("Com base nas evidências, a recomendação é tratar o indicador como malicioso, bloquear e buscar nos registros do ambiente "
                 "quais máquinas e usuários se comunicaram com ele, abrindo incidente caso haja ocorrências.")
    elif level == "medium":
        concl = ("Com base nas evidências, o indicador é suspeito. A recomendação é correlacionar com o contexto interno, como máquina, usuário, "
                 "horário e frequência, antes do encerramento, e bloquear caso surjam outros indícios.")
    elif level == "low":
        concl = ("Com base nas evidências, não há indícios relevantes de atividade maliciosa associada ao indicador no momento da consulta, "
                 "e o alerta pode ser encerrado desde que o contexto local seja consistente com atividade legítima.")
    else:
        concl = "Os dados são insuficientes para concluir. A recomendação é repetir a consulta ou consultar outras fontes antes de encerrar o alerta."
    paras.append(concl)

    lim = []
    if unavailable:
        lim.append("Não foi possível consultar " + ", ".join(unavailable) + ".")
    if level in ("low", "unknown"):
        lim.append("A ausência de detecção não prova que o indicador seja benigno.")
    lim.append("Os dados refletem o momento da consulta e reputações mudam com o tempo.")
    paras.append(" ".join(lim))

    out = []
    for p in paras:
        p = plain(p.replace(SENT, "IOCPLACEHOLDER"))
        p = p if p.endswith(".") else p + "."
        out.append(p.replace("IOCPLACEHOLDER", ioc))
    return "\n\n".join(out)
