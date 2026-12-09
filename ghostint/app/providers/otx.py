"""AlienVault OTX: pulses da comunidade (campanhas, atores, famílias de malware, técnicas MITRE)."""
from urllib.parse import quote

from ..config import settings
from ..ioc import IOC
from .base import Provider, ProviderResult, clean, fact, iso, rel, short

KIND = {"domain": "domain", "url": "url", "hash": "file"}


def _name(x):
    if isinstance(x, dict):
        return x.get("display_name") or x.get("name") or x.get("id")
    return x


def _attack(x):
    if isinstance(x, dict):
        i = x.get("id") or x.get("display_name")
        return {"id": str(i), "name": x.get("name") or "", "tactic": None} if i else None
    return {"id": str(x), "name": "", "tactic": None} if x else None


class OTX(Provider):
    name = "OTX"
    supports = ("ip", "domain", "url", "hash")
    sections = ("discovery", "infrastructure", "history", "threat")
    needs_key = True
    key_hint = "Defina OTX_API_KEY no arquivo .env (chave gratuita em otx.alienvault.com)."
    env_var, signup = "OTX_API_KEY", "https://otx.alienvault.com/settings"
    note = "Pulses são contribuições da comunidade, sem verificação formal."

    def configured(self) -> bool:
        return bool(settings.otx_key)

    async def query(self, client, ioc: IOC) -> ProviderResult:
        kind = ("IPv6" if ioc.subtype == "ipv6" else "IPv4") if ioc.type == "ip" else KIND[ioc.type]
        r = await client.get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{quote(ioc.value, safe='')}/general",
                             headers={"X-OTX-API-KEY": settings.otx_key})
        bad = self.handle_status(r, not_found="Sem pulses para este IOC")
        if bad:
            return bad
        j = r.json()
        info = j.get("pulse_info") or {}
        pulses = [p for p in (info.get("pulses") or []) if isinstance(p, dict)]
        n = int(info.get("count") or len(pulses))
        validation = [v for v in (j.get("validation") or []) if isinstance(v, dict)]
        gui = {"ip": "ip", "domain": "domain", "url": "url", "hash": "file"}[ioc.type]
        link = f"https://otx.alienvault.com/indicator/{gui}/{quote(ioc.value, safe='')}"
        if n == 0 and not validation:
            return ProviderResult(self.name, "not_found", link=link, summary={"Resultado": "Sem pulses para este IOC"})

        pulses.sort(key=lambda p: p.get("created") or "", reverse=True)
        dates = [d for d in (iso(p.get("created")) for p in pulses) if d]
        S = self.name
        facts, extras = [], {}

        def F(section, text, date=None, lnk=None):
            facts.append(fact(section, text, S, date, lnk or link))

        if n:
            F("discovery", f"Citado em {n} pulse(s) do OTX (contribuição da comunidade, sem verificação formal).", dates[0] if dates else None)
        for v in validation[:2]:
            msg = v.get("message") or v.get("name")
            if msg:
                F("discovery", f"Validação do OTX ({v.get('source') or 'n/d'}): {str(msg)[:120]}.")
        if dates:
            F("history", f"Pulses publicados entre {min(dates)[:10]} e {max(dates)[:10]}.", min(dates))

        advs, fams, attacks, inds, ctrs = [], [], {}, [], []
        for p in pulses:
            if p.get("adversary"):
                advs.append(str(p["adversary"]))
            fams += [str(_name(f)) for f in (p.get("malware_families") or []) if _name(f)]
            for a in (p.get("attack_ids") or []):
                at = _attack(a)
                if at:
                    attacks.setdefault(at["id"], at)
            inds += [str(x) for x in (p.get("industries") or [])]
            ctrs += [str(x) for x in (p.get("targeted_countries") or [])]
        uniq = lambda xs: list(dict.fromkeys(xs))  # noqa: E731
        advs, fams, inds, ctrs = uniq(advs), uniq(fams), uniq(inds), uniq(ctrs)

        for p in pulses[:5]:
            pid = p.get("id")
            extra = []
            if p.get("adversary"):
                extra.append(f"adversário {p['adversary']}")
            pf = [str(_name(f)) for f in (p.get("malware_families") or []) if _name(f)]
            if pf:
                extra.append("malware: " + short(pf, 3))
            F("threat", f"Pulse “{str(p.get('name') or 'sem nome')[:80]}” por {p.get('author_name') or 'autor n/d'}"
                        f"{', ' + ', '.join(extra) if extra else ''}.",
              p.get("created"), f"https://otx.alienvault.com/pulse/{pid}" if pid else link)
        if advs:
            F("threat", f"Atores citados (atribuição de terceiros, não confirmada): {short(advs, 5)}.")
        if fams:
            F("threat", f"Famílias de malware citadas: {short(fams, 6)}.")
        if attacks:
            F("threat", "Técnicas MITRE citadas: " + short([f"{a['id']} {a['name']}".strip() for a in attacks.values()], 6, "; ") + ".")
            extras["mitre"] = list(attacks.values())[:20]
        if inds or ctrs:
            F("threat", f"Alvos citados: setores {short(inds, 4) or 'n/d'}, países {short(ctrs, 4) or 'n/d'}.")
        if ioc.type == "ip" and (j.get("asn") or j.get("country_name")):
            F("infrastructure", f"OTX associa o IP a {j.get('asn') or 'ASN n/d'}, país {j.get('country_name') or 'n/d'}.")

        rels = [rel((ioc.type, ioc.value), ("actor", a), "citado com", S, dates[0] if dates else None) for a in advs[:5]]
        rels += [rel((ioc.type, ioc.value), ("malware", f), "citado com", S, dates[0] if dates else None) for f in fams[:6]]
        rels += [rel((ioc.type, ioc.value), ("technique", a["id"], f"{a['id']} {a['name']}".strip()), "citado com", S) for a in list(attacks.values())[:6]]
        risk = min(50, 20 + 8 * n) if n else None
        verdict = "suspicious" if n >= 3 else "unknown"
        return ProviderResult(
            self.name, "ok", risk=risk, verdict=verdict, link=link, extras=extras, facts=facts, relations=rels,
            summary=clean({"Pulses": n, "Mais recente": dates[0] if dates else None,
                           "Atores citados": short(advs, 4), "Famílias citadas": short(fams, 4)}),
            data=clean({"pulses": n, "adversaries": advs, "families": fams, "latest": dates[0] if dates else None,
                        "activity": dates[0] if dates else None}),
        )
