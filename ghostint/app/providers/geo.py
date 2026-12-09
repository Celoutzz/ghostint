from ..ioc import IOC
from .base import Provider, ProviderResult, clean, fact, rel


class IPGeo(Provider):
    """ASN + geolocalização via ipwho.is (sem chave, HTTPS)."""

    name = "ASN / Geolocalização"
    supports = ("ip",)
    sections = ("infrastructure",)
    note = "Sem chave. A geolocalização de IP é uma estimativa."

    async def query(self, client, ioc: IOC) -> ProviderResult:
        r = await client.get(f"https://ipwho.is/{ioc.value}")
        bad = self.handle_status(r)
        if bad:
            return bad
        d = r.json()
        if not d.get("success", False):
            return ProviderResult(self.name, "error", error=d.get("message") or "Consulta de geolocalização falhou.")
        conn = d.get("connection") or {}
        asn = f"AS{conn['asn']}" if conn.get("asn") else None
        place = ", ".join(x for x in (d.get("city"), d.get("region"), d.get("country")) if x)
        geo = clean({
            "country": d.get("country"), "country_code": d.get("country_code"), "region": d.get("region"),
            "city": d.get("city"), "lat": d.get("latitude"), "lon": d.get("longitude"),
            "asn": asn, "org": conn.get("org"), "isp": conn.get("isp"),
        })
        facts = []
        if asn or place:
            facts.append(fact("infrastructure",
                              f"{asn or 'ASN n/d'} {conn.get('org') or ''}, ISP {conn.get('isp') or 'n/d'}, local aproximado {place or 'n/d'} (estimativa).",
                              self.name, None, f"https://ipwho.is/{ioc.value}"))
        return ProviderResult(
            self.name, "ok",
            summary=clean({
                "ASN": asn, "Organização": conn.get("org"), "ISP": conn.get("isp"), "Local": place,
                "Coordenadas": f"{d.get('latitude')}, {d.get('longitude')}" if d.get("latitude") is not None else None,
            }),
            extras={"geo": geo}, facts=facts,
            relations=[rel(("ip", ioc.value), ("asn", asn, f"{asn} {conn.get('org') or ''}".strip()), "pertence a", self.name)] if asn else [], data=clean({"asn": asn, "org": conn.get("org"), "country": d.get("country_code")}),
        )
