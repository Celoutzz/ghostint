"""Orquestra a consulta: detecta o IOC, usa cache, consulta as fontes em paralelo, pontua, monta o briefing e salva."""
import asyncio
from datetime import datetime, timezone

import httpx

from . import briefing, db, graph, scoring, ticket
from .config import settings
from .ioc import defang_value, parse_ioc
from .providers import ALL_PROVIDERS

PROVIDERS = ALL_PROVIDERS


def _active(ioc):
    return [p for p in PROVIDERS if p.enabled() and ioc.type in p.supports]


def _fingerprint(ioc) -> list:
    """Fontes que de fato podem responder agora. Se mudar (ex.: você adicionou uma chave), o cache é ignorado."""
    return sorted(p.name for p in _active(ioc) if p.configured())


async def _query_all(ioc) -> list:
    async with httpx.AsyncClient(
        timeout=settings.timeout, follow_redirects=True, headers={"User-Agent": "Ghostint/3.0"}
    ) as client:
        return await asyncio.gather(*(p.safe_query(client, ioc) for p in _active(ioc)))


def _build(ioc, results: list) -> dict:
    now = datetime.now(timezone.utc)
    provs = [r.to_dict() for r in results if r.status != "skipped"]
    sc = scoring.compute(provs)
    defanged = defang_value(ioc.value, ioc.type)

    mitre, seen = [], set()
    for r in results:
        for t in r.extras.get("mitre", []):
            if t["id"] not in seen:
                seen.add(t["id"])
                mitre.append(t)
    resolved = []
    for r in results:
        for ip in r.extras.get("resolved", []):
            if ip not in resolved:
                resolved.append(ip)
    shots = [s for r in results for s in r.extras.get("screenshots", [])]

    return {
        "ioc": ioc.value,
        "defanged": defanged,
        "type": ioc.type,
        "subtype": ioc.subtype,
        "score": sc["score"],
        "level": sc["level"],
        "recommendation": sc["recommendation"],
        "score_breakdown": sc["breakdown"],
        "providers": provs,
        "geo": next((r.extras["geo"] for r in results if r.extras.get("geo")), None),
        "mitre": mitre,
        "resolved": resolved,
        "screenshots": shots,
        "briefing": briefing.build(ioc, results, sc, defanged, now),
        "graph": graph.build(ioc, results, sc),
        "briefing_version": briefing.VERSION,
        "fp": _fingerprint(ioc),
        # só reaproveita em cache se nenhuma fonte falhou
        "cacheable": not any(p["status"] == "error" for p in provs),
    }


async def enrich(raw: str, force: bool = False) -> dict:
    """Levanta ValueError se o IOC for inválido."""
    ioc = parse_ioc(raw)
    prior = db.repeat_info(ioc.value)  # antes de gravar esta consulta

    cached = None if force else db.latest_cacheable(ioc.value, settings.cache_ttl_hours)
    if cached:
        r = cached["result"]
        # consultas antigas (sem briefing) ou feitas com outro conjunto de fontes não são reaproveitadas
        if r.get("briefing_version") != briefing.VERSION or r.get("fp") != _fingerprint(ioc):
            cached = None
    if cached:
        result = dict(cached["result"])
        result.pop("id", None)
        result["cached"] = True
        result["cached_from"] = cached["created_at"]
    else:
        result = _build(ioc, await _query_all(ioc))
        result["cached"] = False
        result["cached_from"] = None

    result["repeat"] = prior
    result["created_at"] = db.now_iso()
    result["summary_text"] = ticket.build(result)
    result["id"] = db.save(result)
    return result
