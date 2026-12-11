"""Painel de ameaças: últimas notícias de ataques cibernéticos (RSS/Atom de veículos conhecidos).

Segurança:
- URLs fixas no código (nada vem do usuário), então não há SSRF.
- XML lido com defusedxml (bloqueia XXE e bombas de entidades) e com limite de tamanho.
- Todo texto vem sem HTML e truncado; só links https passam. A tela mostra tudo como texto.
- Classificação por palavras-chave é automática e é apresentada como tal (não é fato da fonte).
Nenhum dado de IOC é enviado: são apenas GETs de feeds públicos, feitos quando você abre o painel.
"""
import asyncio
import hashlib
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional

import httpx
from defusedxml import ElementTree as ET

from .extract import extract_iocs
from .providers.base import iso

SOURCES = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("SecurityWeek", "https://feeds.feedburner.com/securityweek"),
    ("The Record", "https://therecord.media/feed"),
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]
# Hosts de onde o Ghostint aceita ler um artigo (os mesmos veículos dos feeds). O usuário nunca informa a URL:
# ele só escolhe um item da lista já carregada, então não há SSRF.
ARTICLE_HOSTS = ("bleepingcomputer.com", "thehackernews.com", "krebsonsecurity.com", "securityweek.com", "therecord.media", "cisa.gov")
MAX_ARTICLE = 1_500_000
ARTICLE_TTL = 3600
_articles: dict = {}
MAX_BYTES = 2_500_000
TTL = 30 * 60
MIN_REFRESH = 60

CATEGORIES = [  # ordem importa: a primeira que casar vence
    ("ransomware", "Ransomware", ("ransomware", "ransom ", "lockbit", "blackcat", "alphv", "akira", "clop", "play ransomware", "extortion", "resgate")),
    ("breach", "Vazamento de dados", ("data breach", "breach", "leak", "stolen data", "exposed data", "vazamento", "exfiltrat")),
    ("exploit", "Vulnerabilidade explorada", ("zero-day", "0-day", "actively exploited", "exploited", "exploit", "kev", "rce ", "cve-")),
    ("apt", "Espionagem e APT", ("apt", "state-sponsored", "nation-state", "espionage", "lazarus", "cyber-espionage", "threat actor", "hacktivist")),
    ("malware", "Malware", ("malware", "botnet", "trojan", "infostealer", "stealer", "backdoor", "loader", "rat ", "spyware")),
    ("phishing", "Phishing e fraude", ("phishing", "scam", "fraud", "smishing", "business email compromise", "fake ")),
    ("ddos", "DDoS e interrupção", ("ddos", "outage", "disrupt", "denial-of-service", "takedown")),
]
OTHER = ("other", "Outros incidentes")
ATTACK_WORDS = ("attack", "hack", "breach", "ransom", "exploit", "malware", "botnet", "campaign", "compromis", "leak", "stolen", "phishing",
                "zero-day", "vulnerab", "backdoor", "ddos", "espionage", "threat actor", "cyberattack", "incident", "scam", "fraud", "cve-")
_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")
_cache: dict = {"ts": 0.0, "data": None, "asked": 0.0}


def _text(s: Optional[str], n: int) -> str:
    s = _TAG.sub(" ", s or "")
    s = re.sub(r"&(?:nbsp|#160);", " ", s)
    s = _WS.sub(" ", s).strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _date(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    raw = raw.strip()
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return iso(raw)


def classify(title: str, desc: str) -> tuple:
    t = f" {title} {desc} ".lower()
    for key, label, words in CATEGORIES:
        if any(w in t for w in words):
            return key, label
    return OTHER


def relevant(title: str, desc: str) -> bool:
    t = f"{title} {desc}".lower()
    return any(w in t for w in ATTACK_WORDS)


def parse(xml: bytes, source: str) -> list:
    """RSS 2.0 e Atom -> itens normalizados. Levanta ValueError se o XML for inválido ou malicioso."""
    try:
        root = ET.fromstring(xml)
    except Exception as e:  # ParseError, EntitiesForbidden, etc.
        raise ValueError(f"XML inválido ({type(e).__name__})")
    items = []
    for el in root.iter():
        if _local(el.tag) not in ("item", "entry"):
            continue
        f = {}
        for ch in el:
            k = _local(ch.tag)
            if k == "link":
                f.setdefault("link", ch.get("href") or (ch.text or "").strip())
            elif k in ("title", "description", "summary", "pubDate", "published", "updated", "date", "encoded"):
                f.setdefault(k, ch.text or "")
        title = _text(f.get("title"), 220)
        desc = _text(f.get("description") or f.get("summary") or f.get("encoded"), 260)
        link = f.get("link") or ""
        if not title or not link.lower().startswith("https://") or len(link) > 600:
            continue
        date = _date(f.get("pubDate") or f.get("published") or f.get("updated") or f.get("date"))
        key, label = classify(title, desc)
        items.append({"id": hashlib.sha1(link.encode()).hexdigest()[:12], "iocs": extract_iocs(f"{title}. {desc}"), "title": title, "summary": desc, "link": link, "date": date, "source": source,
                      "category": key, "category_label": label, "relevant": relevant(title, desc)})
    return items


async def _fetch(client: httpx.AsyncClient, url: str) -> bytes:
    buf = bytearray()
    async with client.stream("GET", url, headers={"Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"}) as r:
        if r.status_code != 200:
            raise ValueError(f"HTTP {r.status_code}")
        async for chunk in r.aiter_bytes():
            buf += chunk
            if len(buf) > MAX_BYTES:
                raise ValueError("resposta grande demais")
    return bytes(buf)


async def fetch_all(client: httpx.AsyncClient, now: Optional[datetime] = None) -> dict:
    now = now or datetime.now(timezone.utc)

    async def one(name, url):
        try:
            return name, parse(await _fetch(client, url), name), None
        except (httpx.HTTPError, ValueError) as e:
            return name, [], str(e) if isinstance(e, ValueError) else "sem conexão"

    res = await asyncio.gather(*(one(n, u) for n, u in SOURCES))
    items, status, dropped = [], [], 0
    for name, its, err in res:
        status.append({"name": name, "ok": err is None, "error": err, "items": len(its)})
        for it in its:
            if it["relevant"]:
                items.append(it)
            else:
                dropped += 1
    seen, uniq = set(), []
    for it in sorted(items, key=lambda x: x["date"] or "", reverse=True):
        k = re.sub(r"\W+", "", it["title"].lower())[:80]
        if k not in seen:
            seen.add(k)
            uniq.append(it)
    uniq = [{k: v for k, v in it.items() if k != "relevant"} for it in uniq[:60]]
    cats = {}
    for it in uniq:
        cats[it["category"]] = cats.get(it["category"], 0) + 1
    labels = {k: l for k, l, _ in CATEGORIES} | {OTHER[0]: OTHER[1]}
    per_day = {}
    for it in uniq:
        if it["date"]:
            per_day[it["date"][:10]] = per_day.get(it["date"][:10], 0) + 1
    return {"items": uniq, "sources": status, "dropped": dropped,
            "categories": [{"key": k, "label": labels[k], "count": n} for k, n in sorted(cats.items(), key=lambda x: -x[1])],
            "per_day": per_day, "fetched_at": now.strftime("%Y-%m-%dT%H:%M:%SZ")}


async def get_news(client_factory, refresh: bool = False) -> dict:
    """Cache em memória (30 min). Atualização manual no máximo 1 vez por minuto."""
    t = time.monotonic()
    fresh = _cache["data"] is not None and t - _cache["ts"] < TTL
    if fresh and not (refresh and t - _cache["asked"] >= MIN_REFRESH):
        return {**_cache["data"], "cached": True}
    _cache["asked"] = t
    async with client_factory() as c:
        data = await fetch_all(c)
    if data["items"] or _cache["data"] is None:
        _cache.update(ts=t, data=data)
    else:  # tudo falhou: mantém o último resultado bom e avisa
        return {**_cache["data"], "cached": True, "stale": True, "sources": data["sources"]}
    return {**data, "cached": False}


class _Text(HTMLParser):
    """Extrai só o texto visível de um HTML (sem script/style). Não executa nem baixa nada."""
    SKIP = {"script", "style", "noscript", "template", "svg", "iframe"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self._skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        if tag in ("p", "li", "br", "div", "h1", "h2", "h3", "pre", "code"):
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def _allowed_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in ARTICLE_HOSTS)


async def _fetch_article(url: str) -> str:
    """GET com redirecionamento manual: toda URL (inclusive redirecionada) precisa ser https e de um veículo permitido."""
    async with httpx.AsyncClient(timeout=15, follow_redirects=False, headers={"User-Agent": "Ghostint/4.0 (article reader)"}) as c:
        for _ in range(4):
            p = urlparse(url)
            if p.scheme != "https" or not _allowed_host(p.hostname or ""):
                raise ValueError("O artigo redireciona para fora dos veículos permitidos.")
            async with c.stream("GET", url) as r:
                if r.status_code in (301, 302, 303, 307, 308):
                    url = urljoin(url, r.headers.get("location", ""))
                    continue
                if r.status_code != 200:
                    raise ValueError(f"HTTP {r.status_code}")
                if "html" not in r.headers.get("content-type", "").lower():
                    raise ValueError("O link não é uma página HTML.")
                buf = bytearray()
                async for chunk in r.aiter_bytes():
                    buf += chunk
                    if len(buf) > MAX_ARTICLE:
                        break
                enc = r.encoding or "utf-8"
            break
        else:
            raise ValueError("Redirecionamentos demais.")
    return bytes(buf).decode(enc, errors="replace")


async def article_iocs(item_id: str) -> dict:
    """IOCs citados no corpo de uma notícia da lista atual. Contata apenas o veículo, nunca o IOC."""
    data = _cache["data"]
    item = next((i for i in (data or {}).get("items", []) if i["id"] == item_id), None)
    if not item:
        raise KeyError("Notícia não encontrada. Atualize o painel e tente de novo.")
    hit = _articles.get(item_id)
    if hit and time.monotonic() - hit[0] < ARTICLE_TTL:
        return hit[1]
    html = await _fetch_article(item["link"])
    p = _Text()
    p.feed(html)
    text = _WS.sub(" ", " ".join(p.parts).replace("\n", " \n "))
    res = {"id": item_id, "title": item["title"], "link": item["link"], "source": item["source"],
           "chars": len(text), "iocs": extract_iocs(text, ARTICLE_HOSTS)}
    _articles[item_id] = (time.monotonic(), res)
    if len(_articles) > 60:
        _articles.pop(next(iter(_articles)))
    return res
