import base64
import hashlib

from ..config import settings
from ..ioc import IOC
from .base import Provider, ProviderResult, clean, fact, iso, rel, short

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"


def _endpoint(ioc: IOC):
    """(caminho da API, link da interface web)"""
    if ioc.type == "ip":
        return f"ip_addresses/{ioc.value}", f"{GUI}/ip-address/{ioc.value}"
    if ioc.type == "domain":
        return f"domains/{ioc.value}", f"{GUI}/domain/{ioc.value}"
    if ioc.type == "hash":
        return f"files/{ioc.value}", f"{GUI}/file/{ioc.value}"
    url_id = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
    return f"urls/{url_id}", f"{GUI}/url/{hashlib.sha256(ioc.value.encode()).hexdigest()}"


def parse_mitre(payload: dict) -> list:
    """Extrai (tática, técnica) de /files/{id}/behaviour_mitre_trees, sem duplicar."""
    out, seen = [], set()
    for sandbox in (payload.get("data") or {}).values():
        for tactic in (sandbox or {}).get("tactics", []) or []:
            for tech in tactic.get("techniques", []) or []:
                key = (tactic.get("id"), tech.get("id"))
                if key in seen or not tech.get("id"):
                    continue
                seen.add(key)
                out.append({
                    "tactic": tactic.get("name"),
                    "tactic_id": tactic.get("id"),
                    "id": tech.get("id"),
                    "name": tech.get("name"),
                })
    return out


class VirusTotal(Provider):
    name = "VirusTotal"
    supports = ("ip", "domain", "url", "hash")
    sections = ("discovery", "infrastructure", "history", "threat")
    needs_key = True
    key_hint = "Defina VT_API_KEY no arquivo .env."
    env_var, signup = "VT_API_KEY", "https://www.virustotal.com/gui/my-apikey"
    note = "Plano grátis: 4 consultas por minuto e 500 por dia."

    def configured(self) -> bool:
        return bool(settings.vt_key)

    async def query(self, client, ioc: IOC) -> ProviderResult:
        path, link = _endpoint(ioc)
        headers = {"x-apikey": settings.vt_key, "Accept": "application/json"}
        r = await client.get(f"{API}/{path}", headers=headers)
        not_found = "URL ainda não analisada no VirusTotal" if ioc.type == "url" else "Sem registro nesta fonte"
        bad = self.handle_status(r, not_found=not_found)
        if bad:
            bad.link = link if bad.status == "not_found" else None
            return bad

        attrs = (r.json().get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        harmless, undet = int(stats.get("harmless", 0)), int(stats.get("undetected", 0))
        total = sum(int(v) for v in stats.values())
        last_analysis = iso(attrs.get("last_analysis_date"))

        if total == 0:
            risk, verdict = None, "unknown"
        else:
            # 1 engine maliciosa = 10 pontos; 10+ = 100. Suspeita vale 4.
            risk = min(100, mal * 10 + sus * 4)
            verdict = "malicious" if mal >= 3 else "suspicious" if (mal or sus) else "clean"

        flagged = [
            f"{eng}: {v.get('result')}"
            for eng, v in (attrs.get("last_analysis_results") or {}).items()
            if v.get("category") == "malicious" and v.get("result")
        ][:5]

        facts, rels = [], []
        root = (ioc.type, ioc.value)

        def F(section, text, date=None):
            facts.append(fact(section, text, self.name, date, link))

        summary = {
            "Detecções": f"{mal} maliciosas, {sus} suspeitas de {total} engines" if total else None,
            "Engines (amostra)": "; ".join(flagged),
            "Reputação (comunidade)": attrs.get("reputation"),
            "Última análise": last_analysis,
        }
        extras = {}
        data = {"mal": mal, "sus": sus, "total": total, "reputation": attrs.get("reputation"),
                "last_analysis": last_analysis,
                "activity": iso(attrs.get("first_submission_date")) if ioc.type in ("url", "hash") else None}

        # ---- Initial discovery
        if total:
            F("discovery", f"{mal} engines classificam como malicioso e {sus} como suspeito, de {total} analisadas.", last_analysis)
            if flagged:
                F("discovery", "Rótulos das engines: " + "; ".join(flagged[:3]) + ".", last_analysis)
        else:
            F("discovery", "O IOC consta no VirusTotal, mas sem resultado de análise por engines.")
        tv = attrs.get("total_votes") or {}
        if tv.get("malicious") or tv.get("harmless"):
            F("history", f"Votos da comunidade: {tv.get('malicious', 0)} malicioso, {tv.get('harmless', 0)} inofensivo "
                         f"(reputação {attrs.get('reputation', 0)}).")
        if last_analysis:
            F("history", f"Última análise das engines: {mal}/{total} detecções.", last_analysis)

        tags = [str(t) for t in (attrs.get("tags") or [])]
        data["tags"] = tags

        if ioc.type == "ip":
            asn = f"AS{attrs['asn']}" if attrs.get("asn") else None
            summary.update({"ASN": asn, "Proprietário": attrs.get("as_owner"), "País": attrs.get("country")})
            if asn:
                F("infrastructure", f"{asn} {attrs.get('as_owner') or ''}, país {attrs.get('country') or 'n/d'}, rede {attrs.get('network') or 'n/d'}.")
                rels.append(rel(root, ("asn", asn, f"{asn} {attrs.get('as_owner') or ''}".strip()), "pertence a", self.name))
            cert = attrs.get("last_https_certificate") or {}
            self._cert_fact(F, cert)
            if tags:
                F("threat", "Tags atribuídas pelo VirusTotal: " + short(tags, 8) + ".")

        elif ioc.type == "domain":
            cats = sorted({str(c) for c in (attrs.get("categories") or {}).values()})
            summary.update({"Categorias": ", ".join(cats[:6]), "Registrar": attrs.get("registrar"),
                            "Criado em": iso(attrs.get("creation_date"))})
            data.update({"creation": iso(attrs.get("creation_date")), "categories": cats})
            recs = [x for x in (attrs.get("last_dns_records") or []) if x.get("value")]
            ips = [x["value"] for x in recs if x.get("type") in ("A", "AAAA")]
            if ips:
                summary["IPs (DNS passivo)"] = ", ".join(ips[:6])
                extras["resolved"] = ips[:10]
            for ip_ in ips[:10]:
                rels.append(rel(root, ("ip", ip_), "resolve para", self.name, attrs.get("last_dns_records_date")))
            if attrs.get("registrar"):
                rels.append(rel(root, ("registrar", attrs["registrar"]), "registrado via", self.name, attrs.get("creation_date")))
            if attrs.get("creation_date"):
                F("infrastructure", f"Domínio registrado{' via ' + attrs['registrar'] if attrs.get('registrar') else ''}.",
                  attrs.get("creation_date"))
            if recs:
                by_type = {}
                for x in recs:
                    by_type.setdefault(x.get("type"), []).append(str(x["value"]))
                txt = "; ".join(f"{t}: {short(v, 4)}" for t, v in list(by_type.items())[:5])
                F("infrastructure", f"DNS conhecido: {txt}.", attrs.get("last_dns_records_date"))
            self._cert_fact(F, attrs.get("last_https_certificate") or {})
            if cats:
                F("threat", "Categorias atribuídas por serviços de classificação: " + short(cats, 6) + ".")
            if tags:
                F("threat", "Tags atribuídas pelo VirusTotal: " + short(tags, 8) + ".")

        elif ioc.type == "url":
            summary.update({"Título": attrs.get("title"), "URL final": attrs.get("last_final_url")})
            chain = attrs.get("redirection_chain") or []
            if attrs.get("first_submission_date"):
                F("history", f"URL submetida pela primeira vez ao VirusTotal"
                             f"{' (' + str(attrs['times_submitted']) + ' submissões no total)' if attrs.get('times_submitted') else ''}.",
                  attrs.get("first_submission_date"))
            if attrs.get("title"):
                F("infrastructure", f"Título da página: “{str(attrs['title'])[:120]}”"
                                    f"{', HTTP ' + str(attrs['last_http_response_code']) if attrs.get('last_http_response_code') else ''}.",
                  attrs.get("last_analysis_date"))
            for a_, b_ in zip(chain[:6], chain[1:7]):
                rels.append(rel(("url", a_), ("url", b_), "redireciona para", self.name))
            if len(chain) > 1:
                F("infrastructure", "Redirecionamentos: " + " → ".join(str(c)[:70] for c in chain[:4]) + ".")
            elif attrs.get("last_final_url") and attrs.get("last_final_url") != ioc.value:
                F("infrastructure", f"URL final após redirecionamento: {str(attrs['last_final_url'])[:120]}.")
                rels.append(rel(root, ("url", attrs["last_final_url"]), "redireciona para", self.name))
            cats = sorted({str(c) for c in (attrs.get("categories") or {}).values()})
            if cats:
                F("threat", "Categorias atribuídas por serviços de classificação: " + short(cats, 6) + ".")
            if tags:
                F("threat", "Tags atribuídas pelo VirusTotal: " + short(tags, 8) + ".")

        elif ioc.type == "hash":
            ptc = attrs.get("popular_threat_classification") or {}
            label = ptc.get("suggested_threat_label")
            data["threat_label"] = label
            summary.update({
                "Nome do arquivo": attrs.get("meaningful_name"),
                "Tipo": attrs.get("type_description"),
                "Tamanho (bytes)": attrs.get("size"),
                "Família/ameaça": label,
                "Primeira submissão": iso(attrs.get("first_submission_date")),
            })
            data["first_submission"] = iso(attrs.get("first_submission_date"))
            F("infrastructure", f"Arquivo: {attrs.get('meaningful_name') or 'sem nome'}; tipo {attrs.get('type_description') or 'n/d'}; "
                                f"{attrs.get('size') or 'n/d'} bytes; SHA-256 {attrs.get('sha256') or 'n/d'}.")
            if attrs.get("first_submission_date"):
                F("history", f"Primeira submissão ao VirusTotal"
                             f"{' (' + str(attrs['times_submitted']) + ' submissões no total)' if attrs.get('times_submitted') else ''}.",
                  attrs.get("first_submission_date"))
            if attrs.get("creation_date"):
                F("history", "Data de compilação/criação declarada no próprio arquivo (pode ser forjada).", attrs.get("creation_date"))
            if label:
                rels.append(rel(root, ("malware", label), "classificado como", self.name, last_analysis))
                cat = short([c.get("value") for c in (ptc.get("popular_threat_category") or [])], 3)
                nm = short([c.get("value") for c in (ptc.get("popular_threat_name") or [])], 3)
                F("threat", f"Classificação do VirusTotal: {label}"
                            f"{', categoria ' + cat if cat else ''}{', nomes ' + nm if nm else ''}.", last_analysis)
            if tags:
                F("threat", "Tags atribuídas pelo VirusTotal: " + short(tags, 8) + ".")
            sbx = attrs.get("sandbox_verdicts") or {}
            for sb, v in list(sbx.items())[:4]:
                if v.get("category"):
                    names = short(v.get("malware_names") or v.get("malware_classification"), 3)
                    F("threat", f"Sandbox {sb}: veredito {v['category']}{' (' + names + ')' if names else ''}.")
            for y in (attrs.get("crowdsourced_yara_results") or [])[:3]:
                F("threat", f"Regra YARA {y.get('rule_name')} (conjunto {y.get('ruleset_name') or 'n/d'}, fonte {y.get('source') or 'n/d'}) casou com o arquivo.")
            if mal or sus:  # economiza cota: só busca MITRE se houver detecção
                try:
                    m = await client.get(f"{API}/{path}/behaviour_mitre_trees", headers=headers)
                    if m.status_code == 200:
                        mitre = parse_mitre(m.json())
                        extras["mitre"] = mitre
                        for t in mitre[:8]:
                            rels.append(rel(root, ("technique", t["id"], f"{t['id']} {t.get('name') or ''}".strip()), "comportamento", self.name))
                        if mitre:
                            F("threat", f"Comportamento em sandbox mapeado para {len(mitre)} técnicas MITRE ATT&CK: "
                                        + short([f"{t['id']} {t.get('name') or ''} ({t.get('tactic') or 'n/d'})" for t in mitre], 8, "; ") + ".")
                except Exception:
                    pass  # MITRE é bônus; nunca quebra a consulta principal

        for c in (attrs.get("crowdsourced_context") or [])[:3]:
            if c.get("title"):
                F("threat", f"Contexto da comunidade ({c.get('source') or 'n/d'}): {str(c['title'])[:140]}"
                            f"{' [' + c['severity'] + ']' if c.get('severity') else ''}.", c.get("timestamp"))

        return ProviderResult(self.name, "ok", risk=risk, verdict=verdict, summary=clean(summary), link=link,
                              extras=extras, facts=facts, data=clean(data), relations=rels)

    @staticmethod
    def _cert_fact(F, cert: dict):
        if not cert:
            return
        issuer = (cert.get("issuer") or {})
        issuer_name = issuer.get("O") or issuer.get("CN")
        subj = (cert.get("subject") or {}).get("CN")
        val = cert.get("validity") or {}
        if issuer_name or val:
            F("infrastructure",
              f"Último certificado TLS observado: emitido por {issuer_name or 'n/d'}"
              f"{', CN ' + subj if subj else ''}; válido de {(iso(val.get('not_before')) or 'n/d')[:10]} "
              f"até {(iso(val.get('not_after')) or 'n/d')[:10]}.", val.get("not_before"))
