from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Optional

import httpx

from ..ioc import IOC

SECTIONS = ("discovery", "infrastructure", "history", "threat")


def clean(d: dict) -> dict:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def iso(v) -> Optional[str]:
    """Normaliza datas vindas das fontes (epoch, ISO, 'YYYY-MM-DD HH:MM:SS UTC') para UTC.

    Devolve 'YYYY-MM-DD' (só data) ou 'YYYY-MM-DDTHH:MM:SSZ'. None se não der para interpretar:
    nunca inventamos data.
    """
    if v in (None, "", 0):
        return None
    try:
        if isinstance(v, (int, float)) or (isinstance(v, str) and v.strip().isdigit()):
            n = float(v)
            if n > 1e11:  # milissegundos
                n /= 1000
            return datetime.fromtimestamp(n, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        s = str(v).strip().replace(" UTC", "")
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if len(s) <= 10:
            return dt.strftime("%Y-%m-%d")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OSError, OverflowError):
        return None


def fact(section: str, text: str, source: str, date=None, link: Optional[str] = None) -> dict:
    """Um FATO: algo que uma fonte retornou. Sempre com origem; data só se a fonte informou."""
    assert section in SECTIONS, section
    return clean({"section": section, "text": text, "source": source, "date": iso(date), "link": link})


def _node(n):
    """(tipo, valor[, rótulo]) -> dict. Valores de domínio/hash/IP são normalizados."""
    t, v = n[0], str(n[1]).strip()
    if t in ("domain", "hash"):
        v = v.lower()
    return {"type": t, "value": v, "label": (n[2] if len(n) > 2 and n[2] else v)}


def rel(a, b, label: str, source: str, date=None) -> dict:
    """Uma RELAÇÃO entre dois indicadores, retornada por uma fonte. Alimenta o grafo."""
    return clean({"a": _node(a), "b": _node(b), "label": label, "source": source, "date": iso(date)})


def short(items, n: int = 5, sep: str = ", ") -> str:
    items = [str(i) for i in (items or []) if i not in (None, "")]
    extra = f" (+{len(items) - n})" if len(items) > n else ""
    return sep.join(items[:n]) + extra


@dataclass
class ProviderResult:
    provider: str
    status: str  # ok | not_found | error | no_key | skipped
    risk: Optional[int] = None  # 0-100, None = esta fonte não opina
    verdict: Optional[str] = None  # malicious | suspicious | clean | benign | noise | unknown
    summary: dict = field(default_factory=dict)
    link: Optional[str] = None
    error: Optional[str] = None
    benign: bool = False  # fonte indica serviço legítimo conhecido
    extras: dict = field(default_factory=dict)  # geo, mitre, resolved, screenshots (não vão pro JSON do card)
    facts: list = field(default_factory=list)  # fatos para o briefing
    data: dict = field(default_factory=dict)  # valores estruturados usados pelas regras de hipótese
    sections: list = field(default_factory=list)  # tópicos do briefing que esta fonte cobre
    relations: list = field(default_factory=list)  # relações entre IOCs para o grafo

    def to_dict(self) -> dict:
        d = asdict(self)
        for k in ("extras", "facts", "data", "sections", "relations"):
            d.pop(k, None)
        return d


class Provider:
    name = "base"
    supports: tuple = ()
    sections: tuple = ("discovery",)
    needs_key = False
    key_hint = ""
    env_var = ""  # nome da variável no .env (a página de Fontes mostra só o nome, nunca o valor)
    signup = ""  # onde obter a chave
    note = ""  # limite/observação da fonte

    def enabled(self) -> bool:
        return True

    def configured(self) -> bool:
        return True

    async def query(self, client: httpx.AsyncClient, ioc: IOC) -> ProviderResult:  # pragma: no cover
        raise NotImplementedError

    def handle_status(self, r: httpx.Response, not_found: str = "Sem registro nesta fonte"):
        """Traduz respostas HTTP não-200 em ProviderResult. Retorna None se for 200."""
        if r.status_code == 404:
            return ProviderResult(self.name, "not_found", summary={"Resultado": not_found})
        if r.status_code in (401, 403):
            return ProviderResult(self.name, "error", error="Chave de API inválida ou sem permissão.")
        if r.status_code == 429:
            return ProviderResult(self.name, "error", error="Limite de requisições atingido. Tente mais tarde.")
        if r.status_code >= 400:
            return ProviderResult(self.name, "error", error=f"A fonte respondeu HTTP {r.status_code}.")
        return None

    async def safe_query(self, client: httpx.AsyncClient, ioc: IOC) -> ProviderResult:
        if not self.configured():
            res = ProviderResult(self.name, "no_key", error=self.key_hint or "Chave de API não configurada.")
        else:
            try:
                res = await self.query(client, ioc)
            except httpx.TimeoutException:
                res = ProviderResult(self.name, "error", error="Tempo esgotado ao consultar a fonte.")
            except httpx.HTTPError as e:
                res = ProviderResult(self.name, "error", error=f"Falha de rede: {type(e).__name__}.")
            except Exception as e:  # uma fonte quebrada nunca derruba a consulta inteira
                res = ProviderResult(self.name, "error", error=f"Erro inesperado: {type(e).__name__}: {e}")
        res.sections = list(self.sections)
        return res
