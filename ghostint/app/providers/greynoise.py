from ..config import settings
from ..ioc import IOC
from .base import Provider, ProviderResult, clean, fact, iso, rel


class GreyNoise(Provider):
    """Community API: diz se o IP é 'ruído de internet' (scanner em massa) ou serviço conhecido (RIOT)."""

    name = "GreyNoise"
    supports = ("ip",)
    sections = ("discovery", "infrastructure", "history", "threat")
    env_var, signup = "GREYNOISE_API_KEY", "https://viz.greynoise.io/account/api-key"
    note = "A Community API funciona sem chave, com limite menor."

    async def query(self, client, ioc: IOC) -> ProviderResult:
        headers = {"Accept": "application/json"}
        if settings.greynoise_key:
            headers["key"] = settings.greynoise_key
        r = await client.get(f"https://api.greynoise.io/v3/community/{ioc.value}", headers=headers)
        bad = self.handle_status(
            r, not_found="Não observado escaneando a internet e fora do dataset RIOT"
        )
        if bad:
            return bad
        d = r.json()
        cls = (d.get("classification") or "unknown").lower()
        noise, riot = bool(d.get("noise")), bool(d.get("riot"))
        name = d.get("name") if d.get("name") not in (None, "unknown") else None
        last = d.get("last_seen")
        link = d.get("link")
        if not (isinstance(link, str) and link.startswith("https://")):
            link = f"https://viz.greynoise.io/ip/{ioc.value}"

        if riot or cls == "benign":
            risk, verdict, benign = 0, "benign", True
        elif cls == "malicious":
            risk, verdict, benign = 80, "malicious", False
        elif noise:
            risk, verdict, benign = 35, "noise", False
        else:
            risk, verdict, benign = None, "unknown", False

        S = self.name
        facts = [fact("discovery",
                      f"Classificação {cls}; ruído de internet {'sim' if noise else 'não'}; serviço conhecido {'sim' if riot else 'não'}.", S, last, link)]
        if riot and name:
            facts.append(fact("infrastructure", f"O IP pertence a um serviço conhecido e legítimo segundo o dataset RIOT: {name}.", S, None, link))
        if noise:
            facts.append(fact("history", "IP observado varrendo/atacando a internet de forma generalizada (sensores GreyNoise).", S, last, link))
        rels = []
        if cls == "malicious" and name:
            facts.append(fact("threat", f"Atividade do IP rotulada como {name}.", S, last, link))
            rels.append(rel(("ip", ioc.value), ("actor", name), "rotulado como", S, last))

        return ProviderResult(
            self.name, "ok", risk=risk, verdict=verdict, benign=benign,
            summary=clean({
                "Classificação": cls,
                "Ruído de internet": "sim" if noise else "não",
                "Serviço conhecido (RIOT)": "sim" if riot else "não",
                "Nome": name,
                "Visto por último": last,
            }),
            link=link, facts=facts, relations=rels,
            data=clean({"classification": cls, "noise": noise, "riot": riot, "name": name, "last_seen": last,
                        "activity": iso(last) if (noise or cls == "malicious") else None}),
        )
