"""Detecção, normalização e defang de IOCs."""
import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)


@dataclass(frozen=True)
class IOC:
    value: str
    type: str  # ip | domain | url | hash
    subtype: Optional[str] = None  # ipv4/ipv6 ou md5/sha1/sha256

    @property
    def host(self) -> Optional[str]:
        if self.type == "url":
            return urlparse(self.value).hostname
        if self.type in ("domain", "ip"):
            return self.value
        return None


def refang(text: str) -> str:
    """Desfaz o 'defang' comum em relatórios (hxxp, [.], etc.)."""
    s = text.strip().strip("<>\"'`, ;")
    s = re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)
    for a, b in (("[://]", "://"), ("[:]", ":"), ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[@]", "@"), ("[dot]", ".")):
        s = s.replace(a, b)
    return s


def _try_ip(s: str):
    try:
        return ipaddress.ip_address(s.strip("[]"))
    except ValueError:
        return None


def parse_ioc(raw: str) -> IOC:
    """Identifica o tipo do IOC. Levanta ValueError com mensagem clara se não der."""
    s = refang(raw or "")
    if not s:
        raise ValueError("IOC vazio.")

    if HEX_RE.match(s) and len(s) in HASH_LEN:
        return IOC(s.lower(), "hash", HASH_LEN[len(s)])

    ip = _try_ip(s)
    if ip is not None:
        if not ip.is_global:
            raise ValueError(
                f"{ip} é um endereço privado/reservado. Não faz sentido consultar em fontes externas."
            )
        return IOC(str(ip), "ip", f"ipv{ip.version}")

    if "://" in s:
        p = urlparse(s)
        if p.scheme.lower() in ("http", "https", "ftp") and p.hostname:
            normalized = p._replace(scheme=p.scheme.lower(), netloc=p.netloc.lower()).geturl()
            return IOC(normalized, "url")
        raise ValueError("URL inválida (use http://, https:// ou ftp://).")

    d = s.lower().rstrip(".")
    if DOMAIN_RE.match(d):
        return IOC(d, "domain")

    # "dominio.com/caminho" sem esquema -> trata como URL
    if "/" in s:
        host = s.split("/", 1)[0].lower()
        if DOMAIN_RE.match(host) or _try_ip(host) is not None:
            return IOC("http://" + host + s[len(host):], "url")

    raise ValueError(f"Não consegui identificar '{raw.strip()[:80]}' como IP, domínio, URL ou hash (MD5/SHA1/SHA256).")


def defang_value(value: str, ioc_type: str) -> str:
    """Versão segura para colar em tickets/e-mails sem virar link clicável."""
    if ioc_type == "hash":
        return value
    out = value.replace(".", "[.]")
    if ioc_type == "url":
        out = re.sub(r"^http", "hxxp", out, flags=re.IGNORECASE)
        out = out.replace("://", "[://]")
    return out
