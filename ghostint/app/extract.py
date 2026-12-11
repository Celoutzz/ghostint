"""Extração local de IOCs a partir de texto (relatórios, notícias).

Segurança: é só regex sobre texto, sem rede, sem executar nada. O texto vem de terceiros, então o resultado é
sempre uma LISTA de candidatos que o analista revisa; nada é consultado automaticamente. É heurístico:
domínios de grandes empresas e dos próprios veículos são descartados (costumam ser citados como contexto,
não como indicador), mas isso não é garantia, por isso a tela pede revisão.
"""
import ipaddress
import re
from urllib.parse import urlparse

from .ioc import defang_value, parse_ioc

MAX_TEXT = 200_000
MAX_IOCS = 60

TLDS = set("""com net org info biz io co us uk de ru cn ir kp br in fr nl it es pl ua tr jp kr au ca se no fi ch at be cz ro bg hu
gr pt il sg hk tw vn id my th ph pk bd ng za eg ar mx cl pe xyz top site online live club shop store app dev cloud tech link click
pw cc tk ml ga cf gq ws me tv to su ly gl one pro icu vip work today space website fun host sbs cfd lat buzz rest cyou monster
bar life news world network digital email services support download cam fit mobi name onion""".split())

# Citados como contexto (empresas, órgãos, veículos), raramente são o indicador
BENIGN = ("google.com", "googleapis.com", "gstatic.com", "microsoft.com", "windows.com", "office.com", "apple.com", "amazon.com",
          "github.com", "twitter.com", "x.com", "facebook.com", "linkedin.com", "youtube.com", "wikipedia.org", "mozilla.org",
          "mitre.org", "nist.gov", "cisa.gov", "fbi.gov", "justice.gov", "europa.eu", "virustotal.com", "example.com", "example.org",
          "bleepingcomputer.com", "thehackernews.com", "krebsonsecurity.com", "securityweek.com", "therecord.media",
          "feedburner.com", "cloudflare.com", "w3.org", "schema.org")

_DEFANG = (("hxxp", "http"), ("hXXp", "http"), ("[://]", "://"), ("[:]", ":"), ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."))
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`\])}]{3,300}", re.I)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
_HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_DOMAIN = re.compile(r"(?<![\w@./:-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w@-])", re.I)


def _refang(text: str) -> str:
    for a, b in _DEFANG:
        text = re.sub(re.escape(a), b, text, flags=re.I) if a.lower() == a else text.replace(a, b)
    return text


def _benign(host: str, extra: tuple = ()) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in BENIGN + tuple(extra))


def extract_iocs(text: str, ignore_hosts: tuple = ()) -> list:
    """Devolve [{value,type,subtype,defanged,count}], hashes primeiro, depois IPs, URLs e domínios."""
    text = _refang((text or "")[:MAX_TEXT])
    found: dict = {}

    def add(kind: str, raw: str):
        try:
            ioc = parse_ioc(raw)
        except ValueError:
            return
        e = found.setdefault(ioc.value, {"value": ioc.value, "type": ioc.type, "subtype": ioc.subtype,
                                         "defanged": defang_value(ioc.value, ioc.type), "count": 0})
        e["count"] += 1

    url_hosts = set()
    for m in _URL.finditer(text):
        u = m.group(0).rstrip(".,;:!?)")
        host = (urlparse(u).hostname or "").lower()
        if not host or _benign(host, ignore_hosts):
            continue
        url_hosts.add(host)
        add("url", u)
    text_wo_urls = _URL.sub(" ", text)
    for m in _HASH.finditer(text_wo_urls):
        add("hash", m.group(0))
    for m in _IPV4.finditer(text_wo_urls):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        if ip.is_global:
            add("ip", str(ip))
    for m in _DOMAIN.finditer(text_wo_urls):
        d = m.group(1).lower().rstrip(".")
        if d.rsplit(".", 1)[-1] not in TLDS or _benign(d, ignore_hosts) or d in url_hosts:
            continue
        if re.fullmatch(r"[\d.]+", d):
            continue
        add("domain", d)
    order = {"hash": 0, "ip": 1, "url": 2, "domain": 3}
    out = sorted(found.values(), key=lambda x: (order[x["type"]], -x["count"], x["value"]))
    return out[:MAX_IOCS]
