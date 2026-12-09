"""abuse.ch: URLhaus (URLs/hosts/payloads de malware), MalwareBazaar (amostras) e ThreatFox (IOCs de C2/malware).

As três APIs usam a mesma chave (Auth-Key gratuita em auth.abuse.ch -> ABUSECH_API_KEY).
"""
from ..config import settings
from ..ioc import IOC
from .base import Provider, ProviderResult, clean, fact, iso, rel, short

URLHAUS = "https://urlhaus-api.abuse.ch/v1"


def _h():
    return {"Auth-Key": settings.abusech_key, "Accept": "application/json"}


class _AbuseCh(Provider):
    needs_key = True
    key_hint = "Defina ABUSECH_API_KEY no arquivo .env (chave gratuita em auth.abuse.ch)."
    env_var, signup = "ABUSECH_API_KEY", "https://auth.abuse.ch"
    note = "A mesma chave vale para URLhaus, MalwareBazaar e ThreatFox."

    def configured(self) -> bool:
        return bool(settings.abusech_key)


class URLhaus(_AbuseCh):
    name = "URLhaus"
    supports = ("url", "domain", "ip", "hash")
    sections = ("discovery", "infrastructure", "history", "threat")

    async def query(self, client, ioc: IOC) -> ProviderResult:
        if ioc.type == "url":
            r = await client.post(f"{URLHAUS}/url/", data={"url": ioc.value}, headers=_h())
        elif ioc.type == "hash":
            if ioc.subtype == "sha1":
                return ProviderResult(self.name, "skipped")
            key = "md5_hash" if ioc.subtype == "md5" else "sha256_hash"
            r = await client.post(f"{URLHAUS}/payload/", data={key: ioc.value}, headers=_h())
        else:
            r = await client.post(f"{URLHAUS}/host/", data={"host": ioc.value}, headers=_h())
        bad = self.handle_status(r)
        if bad:
            return bad
        j = r.json()
        qs = j.get("query_status")
        if qs in ("no_results", "not_found"):
            return ProviderResult(self.name, "not_found", summary={"Resultado": "Sem registro no URLhaus"})
        if qs != "ok":
            return ProviderResult(self.name, "error", error=f"URLhaus respondeu: {qs}.")

        S, facts, rels = self.name, [], []
        root = (ioc.type, ioc.value)
        link = {"url": j.get("urlhaus_reference") or "https://urlhaus.abuse.ch/browse/",
                "hash": f"https://urlhaus.abuse.ch/browse.php?search={ioc.value}"}.get(
            ioc.type, f"https://urlhaus.abuse.ch/host/{ioc.value}/")

        def F(section, text, date=None):
            facts.append(fact(section, text, S, date, link))

        if ioc.type == "url":
            online = (j.get("url_status") or "").lower() == "online"
            F("discovery", f"URL listada no URLhaus, status {j.get('url_status') or 'n/d'}, ameaça {j.get('threat') or 'n/d'}.", j.get("date_added"))
            F("history", "URL adicionada ao URLhaus.", j.get("date_added"))
            if j.get("last_online"):
                F("history", "Última vez em que a URL foi vista online pelo URLhaus.", j.get("last_online"))
            if j.get("tags"):
                F("threat", f"Tags no URLhaus: {short(j['tags'], 8)}.", j.get("date_added"))
            for k, v in (j.get("blacklists") or {}).items():
                if v and str(v).lower() != "not listed":
                    F("threat", f"Listada na blocklist {k}: {v}.")
            for p in (j.get("payloads") or [])[:3]:
                F("threat", f"Payload servido: {p.get('file_type') or 'tipo n/d'}, assinatura {p.get('signature') or 'n/d'}, SHA-256 {p.get('response_sha256') or 'n/d'}.", p.get("firstseen"))
                if p.get("response_sha256"):
                    rels.append(rel(root, ("hash", p["response_sha256"]), "serve payload", S, p.get("firstseen")))
                if p.get("signature"):
                    rels.append(rel(("hash", p.get("response_sha256") or p.get("signature")), ("malware", p["signature"]), "assinatura", S, p.get("firstseen")))
            risk, verdict = (90 if online else 65), "malicious"
            act = iso(j.get("last_online") or j.get("date_added"))
            summary = {"Status": j.get("url_status"), "Ameaça": j.get("threat"), "Adicionada em": iso(j.get("date_added")),
                       "Tags": short(j.get("tags"), 6)}
        elif ioc.type == "hash":
            F("discovery", f"Payload no URLhaus: {j.get('file_type') or 'tipo n/d'}, assinatura {j.get('signature') or 'n/d'}, {j.get('url_count') or 'n/d'} URL(s).", j.get("firstseen"))
            F("history", f"Primeiro avistamento do payload no URLhaus, último em {(iso(j.get('lastseen')) or 'n/d')[:10]}.", j.get("firstseen"))
            if j.get("signature"):
                F("threat", f"Assinatura atribuída pelo URLhaus: {j['signature']}.", j.get("firstseen"))
                rels.append(rel(root, ("malware", j["signature"]), "assinatura", S, j.get("firstseen")))
            urls = [u.get("url") for u in (j.get("urls") or []) if u.get("url")]
            if urls:
                F("infrastructure", "Distribuído a partir de: " + short([u[:80] for u in urls], 2) + ".", j.get("firstseen"))
                for u_ in urls[:5]:
                    rels.append(rel(("url", u_), root, "distribui", S, j.get("firstseen")))
            risk, verdict = 85, "malicious"
            act = iso(j.get("lastseen") or j.get("firstseen"))
            summary = {"Assinatura": j.get("signature"), "Tipo": j.get("file_type"), "URLs": j.get("url_count"),
                       "Primeira vez": iso(j.get("firstseen"))}
        else:  # host (ip/domain)
            urls = [u for u in (j.get("urls") or []) if isinstance(u, dict)]
            cnt = int(j.get("url_count") or len(urls) or 0)
            online = sum(1 for u in urls if (u.get("url_status") or "").lower() == "online")
            if cnt == 0:
                return ProviderResult(self.name, "not_found", summary={"Resultado": "Host sem URLs de malware no URLhaus"})
            F("discovery", f"{cnt} URL(s) de malware no URLhaus, {online} online entre as {len(urls)} retornadas.", j.get("firstseen"))
            F("history", "Primeiro registro do host no URLhaus.", j.get("firstseen"))
            for u in sorted(urls, key=lambda x: x.get("date_added") or "", reverse=True)[:3]:
                F("threat", f"URL {str(u.get('url'))[:90]} com status {u.get('url_status') or 'n/d'}, ameaça {u.get('threat') or 'n/d'}"
                            f"{', tags ' + short(u.get('tags'), 4) if u.get('tags') else ''}.", u.get("date_added"))
            for k, v in (j.get("blacklists") or {}).items():
                if v and str(v).lower() != "not listed":
                    F("threat", f"Host listado na blocklist {k}: {v}.")
            for u in urls[:6]:
                if u.get("url"):
                    rels.append(rel(root, ("url", u["url"]), "hospeda", S, u.get("date_added")))
            risk, verdict = (85 if online else 60), "malicious"
            act = max((iso(u.get("date_added")) for u in urls if iso(u.get("date_added"))), default=iso(j.get("firstseen")))
            summary = {"URLs de malware": cnt, "Online agora": online, "Primeiro registro": iso(j.get("firstseen"))}

        return ProviderResult(self.name, "ok", risk=risk, verdict=verdict, link=link, summary=clean(summary),
                              facts=facts, relations=rels, data=clean({"listed": True, "risk": risk, "activity": act}))


class MalwareBazaar(_AbuseCh):
    name = "MalwareBazaar"
    supports = ("hash",)
    sections = ("discovery", "infrastructure", "history", "threat")

    async def query(self, client, ioc: IOC) -> ProviderResult:
        r = await client.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": ioc.value}, headers=_h())
        bad = self.handle_status(r)
        if bad:
            return bad
        j = r.json()
        qs = j.get("query_status")
        if qs in ("hash_not_found", "no_results"):
            return ProviderResult(self.name, "not_found", summary={"Resultado": "Amostra não catalogada no MalwareBazaar"})
        if qs != "ok" or not j.get("data"):
            return ProviderResult(self.name, "error", error=f"MalwareBazaar respondeu: {qs}.")
        d = j["data"][0]
        link = f"https://bazaar.abuse.ch/sample/{d.get('sha256_hash') or ioc.value}/"
        S = self.name
        facts = [
            fact("discovery", f"Amostra no MalwareBazaar: {d.get('file_type') or 'tipo n/d'}, assinatura {d.get('signature') or 'sem assinatura'}.", S, d.get("first_seen"), link),
            fact("history", f"Primeiro avistamento da amostra no MalwareBazaar, último em {(iso(d.get('last_seen')) or 'n/d')[:10]}.",
                 S, d.get("first_seen"), link),
            fact("infrastructure", f"Arquivo {d.get('file_name') or 'sem nome'}, {d.get('file_size') or 'n/d'} bytes, SHA-256 {d.get('sha256_hash') or 'n/d'}.", S, None, link),
        ]
        if d.get("signature") or d.get("tags"):
            facts.append(fact("threat", f"Assinatura {d.get('signature') or 'n/d'}, tags {short(d.get('tags'), 6) or 'n/d'}"
                                        f"{', entrega ' + d['delivery_method'] if d.get('delivery_method') else ''}.", S, d.get("first_seen"), link))
        clam = ((d.get("intelligence") or {}).get("clamav")) or []
        if clam:
            facts.append(fact("threat", f"Assinaturas ClamAV: {short(clam, 5)}.", S, None, link))
        rels = [rel(("hash", ioc.value), ("malware", d["signature"]), "assinatura", S, d.get("first_seen"))] if d.get("signature") else []
        return ProviderResult(self.name, "ok", risk=90, verdict="malicious", link=link, facts=facts, relations=rels,
                              summary=clean({"Assinatura": d.get("signature"), "Tipo": d.get("file_type"),
                                             "Primeira vez": iso(d.get("first_seen")), "Tags": short(d.get("tags"), 6)}),
                              data=clean({"listed": True, "signature": d.get("signature"),
                                          "activity": iso(d.get("last_seen") or d.get("first_seen"))}))


class ThreatFox(_AbuseCh):
    name = "ThreatFox"
    supports = ("ip", "domain", "url", "hash")
    sections = ("discovery", "history", "threat")

    async def query(self, client, ioc: IOC) -> ProviderResult:
        if ioc.type == "hash":
            if ioc.subtype == "sha1":
                return ProviderResult(self.name, "skipped")
            body = {"query": "search_hash", "hash": ioc.value}
        else:
            body = {"query": "search_ioc", "search_term": ioc.value, "exact_match": ioc.type != "ip"}
        r = await client.post("https://threatfox-api.abuse.ch/api/v1/", json=body, headers=_h())
        bad = self.handle_status(r)
        if bad:
            return bad
        j = r.json()
        qs = j.get("query_status")
        if qs in ("no_result", "no_results"):
            return ProviderResult(self.name, "not_found", summary={"Resultado": "Sem registro no ThreatFox"})
        if qs != "ok" or not isinstance(j.get("data"), list):
            return ProviderResult(self.name, "error", error=f"ThreatFox respondeu: {qs}.")
        rows = j["data"]
        if ioc.type == "ip":  # a busca por IP também casa "ip:porta" e substrings: filtra pelo host exato
            rows = [x for x in rows if str(x.get("ioc", "")).rsplit(":", 1)[0].strip("[]") == ioc.value]
        if not rows:
            return ProviderResult(self.name, "not_found", summary={"Resultado": "Sem registro no ThreatFox"})
        rows.sort(key=lambda x: x.get("first_seen") or "", reverse=True)
        S, facts = self.name, []
        conf = max(int(x.get("confidence_level") or 0) for x in rows)
        for x in rows[:3]:
            lnk = f"https://threatfox.abuse.ch/ioc/{x.get('id')}/" if x.get("id") else "https://threatfox.abuse.ch/"
            facts.append(fact("threat",
                              f"{x.get('threat_type_desc') or x.get('threat_type') or 'IOC de ameaça'}, malware {x.get('malware_printable') or x.get('malware') or 'n/d'}, "
                              f"confiança {x.get('confidence_level', 'n/d')}%"
                              f"{', tags ' + short(x.get('tags'), 3) if x.get('tags') else ''}.", S, x.get("first_seen"), lnk))
        first = min((iso(x.get("first_seen")) for x in rows if iso(x.get("first_seen"))), default=None)
        last = max((iso(x.get("last_seen") or x.get("first_seen")) for x in rows if iso(x.get("last_seen") or x.get("first_seen"))), default=None)
        facts.insert(0, fact("discovery", f"{len(rows)} registro(s) no ThreatFox (feed de C2 e infraestrutura de malware).",
                             S, last, "https://threatfox.abuse.ch/browse/"))
        if first:
            facts.append(fact("history", f"Registros no ThreatFox entre {first[:10]} e {(last or first)[:10]}.", S, first,
                              "https://threatfox.abuse.ch/browse/"))
        malware = list(dict.fromkeys(str(x.get("malware_printable") or x.get("malware")) for x in rows if x.get("malware_printable") or x.get("malware")))
        rels = [rel((ioc.type, ioc.value), ("malware", m), "associado a", S, last) for m in malware[:5]]
        return ProviderResult(self.name, "ok", risk=85 if conf >= 75 else 65, verdict="malicious",
                              link="https://threatfox.abuse.ch/browse/", facts=facts, relations=rels,
                              summary=clean({"Registros": len(rows), "Malware": short(malware, 4), "Confiança máx.": f"{conf}%",
                                             "Primeiro": first, "Último": last}),
                              data=clean({"listed": True, "malware": malware, "confidence": conf, "activity": last}))
