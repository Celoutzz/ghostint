"""urlscan.io: varreduras públicas já existentes (screenshot, IPs, TLS, veredito).

A busca funciona sem chave (com limite menor). NÃO dispara varredura nova: isso só acontece quando
você clica no botão explícito da interface (veja /api/urlscan/submit), porque o site alvo recebe a visita.
"""
import re
from urllib.parse import quote

from ..config import settings
from ..ioc import IOC
from .base import Provider, ProviderResult, clean, fact, iso, rel, short

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
API = "https://urlscan.io/api/v1"


def screenshot_url(uuid: str) -> str:
    return f"https://urlscan.io/screenshots/{uuid}.png"


def report_url(uuid: str) -> str:
    return f"https://urlscan.io/result/{uuid}/"


def _lq(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _uuid(item: dict):
    u = (item.get("task") or {}).get("uuid") or item.get("_id")
    return u if isinstance(u, str) and UUID_RE.match(u) else None


def _brands(v) -> list:
    out = []
    for b in v or []:
        n = b.get("name") or b.get("key") if isinstance(b, dict) else b
        if n:
            out.append(str(n))
    return out


class UrlScan(Provider):
    name = "urlscan.io"
    supports = ("url", "domain", "ip")
    sections = ("discovery", "infrastructure", "history", "threat")
    env_var, signup = "URLSCAN_API_KEY", "https://urlscan.io/user/profile"
    note = "A busca de varreduras existentes funciona sem chave. A chave só é necessária para solicitar uma varredura nova."

    def _headers(self):
        h = {"Accept": "application/json"}
        if settings.urlscan_key:
            h["API-Key"] = settings.urlscan_key
        return h

    async def _search(self, client, q: str):
        r = await client.get(f"{API}/search/", params={"q": q, "size": 20}, headers=self._headers())
        bad = self.handle_status(r)
        if bad:
            return bad, None
        j = r.json()
        items = [i for i in (j.get("results") or []) if isinstance(i, dict)]
        items.sort(key=lambda i: (i.get("task") or {}).get("time") or "", reverse=True)
        return None, {"items": items, "total": j.get("total") or len(items), "more": bool(j.get("has_more"))}

    async def query(self, client, ioc: IOC) -> ProviderResult:
        host = ioc.host
        if ioc.type == "ip":
            q = f"ip:{_lq(ioc.value)}"
        elif ioc.type == "domain":
            q = f"domain:{_lq(ioc.value)}"
        else:
            q = f"task.url:{_lq(ioc.value)}"
        search_link = f"https://urlscan.io/search/#{quote(q, safe='')}"

        bad, res = await self._search(client, q)
        if bad:
            bad.link = search_link if bad.status == "not_found" else None
            return bad
        scope = "esta URL" if ioc.type == "url" else ("este IP" if ioc.type == "ip" else "este domínio")
        dom_res = None
        if ioc.type == "url" and host:  # além da URL exata, o histórico do domínio
            dq = f"domain:{_lq(host)}"
            bad2, dom_res = await self._search(client, dq)
            if bad2:
                dom_res = None

        base = res if res["items"] else dom_res
        if not base or not base["items"]:
            return ProviderResult(self.name, "not_found", link=search_link,
                                  summary={"Resultado": "Nenhuma varredura pública encontrada"})

        items = base["items"]
        latest = items[0]
        latest_time = iso((latest.get("task") or {}).get("time"))
        oldest_time = iso((items[-1].get("task") or {}).get("time"))
        uuid = _uuid(latest)
        link = report_url(uuid) if uuid else search_link
        total = base["total"]
        S = self.name
        facts, extras, rels = [], {}, []
        dom_node = ("domain", host) if host else None

        def F(section, text, date=None, lnk=None):
            facts.append(fact(section, text, S, date, lnk or link))

        mais = "mais de " if base["more"] else ""
        if ioc.type == "url" and res["items"]:
            F("discovery", f"URL varrida {mais}{total} vez(es) no urlscan.io.", latest_time)
        elif ioc.type == "url":
            F("discovery", f"URL sem varredura pública; o domínio {host} tem {mais}{total}.", latest_time)
        else:
            F("discovery", f"{scope.capitalize()} em {mais}{total} varreduras públicas do urlscan.io.", latest_time)
        if len(items) > 1 and oldest_time:
            F("history", f"Varreduras mais antigas entre as {len(items)} mais recentes (a primeira de todas pode ser anterior).", oldest_time)

        pages = [i.get("page") or {} for i in items]
        if ioc.type == "ip":
            doms = []
            for p in pages:
                d = p.get("domain")
                if d and d not in doms:
                    doms.append(d)
            if doms:
                F("infrastructure", f"Domínios vistos neste IP: {short(doms, 6)}.", latest_time)
            for d_ in doms[:8]:
                rels.append(rel(("ip", ioc.value), ("domain", d_), "hospeda", S, latest_time))
            extras["resolved"] = []
        else:
            ips, seen = [], set()
            for p in pages:
                ip = p.get("ip")
                if ip and ip not in seen:
                    seen.add(ip)
                    ips.append(f"{ip}{' (' + p['asnname'] + ')' if p.get('asnname') else ''}")
            if ips:
                F("infrastructure", f"IPs que serviram o conteúdo: {short(ips, 4)}.", latest_time)
                extras["resolved"] = list(seen)[:10]
            for p in pages:
                ip_ = p.get("ip")
                if ip_ and dom_node and any(r_["b"]["value"] == ip_ for r_ in rels) is False and len([r_ for r_ in rels if r_["label"] == "servido por"]) < 6:
                    rels.append(rel(dom_node, ("ip", ip_), "servido por", S, (latest.get("task") or {}).get("time")))
                    if p.get("asn") or p.get("asnname"):
                        a_ = str(p.get("asn") or p.get("asnname"))
                        rels.append(rel(("ip", ip_), ("asn", a_, f"{p.get('asn') or ''} {p.get('asnname') or ''}".strip()), "pertence a", S))

        malicious, categories, brands, score = False, [], [], None
        if ioc.type != "ip" and uuid:
            try:
                dr = await client.get(f"{API}/result/{uuid}/", headers=self._headers())
                if dr.status_code == 200:
                    dj = dr.json()
                    pg = dj.get("page") or {}
                    lists = dj.get("lists") or {}
                    ov = (dj.get("verdicts") or {}).get("overall") or {}
                    malicious = bool(ov.get("malicious"))
                    categories = [str(c) for c in (ov.get("categories") or [])]
                    brands = _brands(ov.get("brands"))
                    score = ov.get("score")
                    F("infrastructure",
                      f"Última varredura: IP {pg.get('ip') or 'n/d'} {pg.get('country') or ''}, servidor {pg.get('server') or 'n/d'}, "
                      f"HTTP {pg.get('status') or 'n/d'}{', título “' + str(pg['title'])[:80] + '”' if pg.get('title') else ''}.", latest_time)
                    if pg.get("tlsIssuer"):
                        F("infrastructure", f"Certificado TLS da varredura: emitido por {pg['tlsIssuer']}"
                                            f"{', válido desde ' + iso(pg.get('tlsValidFrom'))[:10] if iso(pg.get('tlsValidFrom')) else ''}"
                                            f"{' por ' + str(pg['tlsValidDays']) + ' dias' if pg.get('tlsValidDays') else ''}.",
                          pg.get("tlsValidFrom"))
                    nd, ni = len(lists.get("domains") or []), len(lists.get("ips") or [])
                    if nd or ni:
                        F("infrastructure", f"A página carregou recursos de {nd} domínios e {ni} IPs.", latest_time)
                    for d_ in [x for x in (lists.get("domains") or []) if x and x != host][:6]:
                        if dom_node:
                            rels.append(rel(dom_node, ("domain", d_), "carrega recursos de", S, latest_time))
                    if malicious:
                        F("threat", f"Varredura classificada como maliciosa pelo urlscan.io, score {score}"
                                    f"{', categorias ' + short(categories, 4) if categories else ''}.", latest_time)
                    if brands:
                        F("threat", f"Marcas detectadas pelo urlscan.io: {short(brands, 4)} (detecção automática, não prova fraude).", latest_time)
            except Exception:
                pass  # o detalhe é bônus; a busca já deu o essencial

        if uuid:
            extras["screenshots"] = [{"url": screenshot_url(uuid), "report": report_url(uuid), "date": latest_time,
                                      "page_url": str((latest.get("page") or {}).get("url") or "")[:200]}]

        risk = 85 if malicious else None
        verdict = "malicious" if malicious else "unknown"
        summary = clean({
            "Varreduras públicas": f"{mais}{total}",
            "Mais recente": latest_time,
            "IPs vistos": short([p.get("ip") for p in pages if p.get("ip")], 4),
            "Veredito urlscan": "malicioso" if malicious else None,
            "Marcas detectadas": short(brands, 4),
        })
        return ProviderResult(self.name, "ok", risk=risk, verdict=verdict, summary=summary, link=link, extras=extras, relations=rels,
                              facts=facts, data=clean({"total": total, "latest": latest_time, "oldest": oldest_time,
                                                       "malicious": malicious, "brands": brands, "categories": categories,
                                                       "activity": latest_time}))
