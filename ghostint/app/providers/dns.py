import asyncio
import socket
from datetime import datetime, timezone

from ..config import settings
from ..ioc import IOC, _try_ip
from .base import Provider, ProviderResult, fact, rel


class DNSResolver(Provider):
    """Resolução DNS ATIVA. Desligada por padrão (ENABLE_DNS_RESOLUTION=true para ligar).

    Cuidado de OPSEC: resolver um domínio malicioso a partir da sua máquina gera tráfego DNS
    que o dono do domínio pode observar. O VirusTotal já devolve registros DNS passivos.
    """

    name = "DNS (ativo)"
    supports = ("domain", "url")
    sections = ("infrastructure",)
    env_var = "ENABLE_DNS_RESOLUTION"
    note = "Desligada por padrão: resolver um domínio malicioso a partir desta máquina gera tráfego que o atacante pode ver."

    def enabled(self) -> bool:
        return settings.enable_dns

    async def query(self, client, ioc: IOC) -> ProviderResult:
        host = ioc.host
        if not host or _try_ip(host) is not None:
            return ProviderResult(self.name, "skipped")
        try:
            infos = await asyncio.wait_for(
                asyncio.to_thread(socket.getaddrinfo, host, None, 0, socket.SOCK_STREAM), timeout=8
            )
        except socket.gaierror:
            return ProviderResult(self.name, "not_found", summary={"Resultado": "O domínio não resolve (NXDOMAIN ou sem registro A/AAAA)"})
        ips = sorted({i[4][0] for i in infos})
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return ProviderResult(
            self.name, "ok", summary={"IPs resolvidos": ", ".join(ips)}, extras={"resolved": ips},
            facts=[fact("infrastructure", f"Resolução DNS feita agora, desta máquina: {', '.join(ips[:6])}.", self.name, now)],
            relations=[rel(("domain", host), ("ip", ip), "resolve para", self.name, now) for ip in ips[:8]],
        )
