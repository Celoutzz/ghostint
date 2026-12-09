from ..config import settings
from ..ioc import IOC
from .base import Provider, ProviderResult, clean, fact, iso


class AbuseIPDB(Provider):
    name = "AbuseIPDB"
    supports = ("ip",)
    sections = ("discovery", "infrastructure", "history")
    needs_key = True
    key_hint = "Defina ABUSEIPDB_API_KEY no arquivo .env."
    env_var, signup = "ABUSEIPDB_API_KEY", "https://www.abuseipdb.com/account/api"
    note = "Plano grátis: 1.000 consultas por dia."

    def configured(self) -> bool:
        return bool(settings.abuseipdb_key)

    async def query(self, client, ioc: IOC) -> ProviderResult:
        r = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ioc.value, "maxAgeInDays": 90},
            headers={"Key": settings.abuseipdb_key, "Accept": "application/json"},
        )
        bad = self.handle_status(r)
        if bad:
            return bad
        d = r.json().get("data", {})
        score = int(d.get("abuseConfidenceScore") or 0)
        reports, users = int(d.get("totalReports") or 0), int(d.get("numDistinctUsers") or 0)
        last = d.get("lastReportedAt")
        verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
        link = f"https://www.abuseipdb.com/check/{ioc.value}"

        facts = [fact("discovery", f"Abuso {score}%: {reports} relatórios de {users} usuários em 90 dias.", self.name, last, link)]
        if reports == 0:
            facts.append(fact("history", "Nenhum relatório de abuso nos últimos 90 dias.", self.name, None, link))
        else:
            facts.append(fact("history", f"Último relatório de abuso ({reports} em 90 dias).",
                              self.name, last, link))
        bits = [x for x in (d.get("isp"), d.get("usageType"), d.get("domain"), d.get("countryCode")) if x]
        if bits:
            facts.append(fact("infrastructure",
                              f"ISP {d.get('isp') or 'n/d'}, uso {d.get('usageType') or 'n/d'}, domínio {d.get('domain') or 'n/d'}.",
                              self.name, None, link))
        if d.get("isTor"):
            facts.append(fact("infrastructure", "O IP é um nó de saída Tor segundo o AbuseIPDB.", self.name, None, link))

        return ProviderResult(
            self.name, "ok", risk=score, verdict=verdict,
            summary=clean({
                "Confiança de abuso": f"{score}%",
                "Relatórios (90 dias)": d.get("totalReports"),
                "Usuários distintos": d.get("numDistinctUsers"),
                "ISP": d.get("isp"),
                "Tipo de uso": d.get("usageType"),
                "Domínio": d.get("domain"),
                "Nó Tor": "sim" if d.get("isTor") else None,
                "Último relatório": d.get("lastReportedAt"),
            }),
            link=link, facts=facts,
            data=clean({"score": score, "reports": reports, "users": users, "usage_type": d.get("usageType"),
                        "isp": d.get("isp"), "is_tor": bool(d.get("isTor")), "last": last,
                        "activity": iso(last) if reports else None}),
        )
