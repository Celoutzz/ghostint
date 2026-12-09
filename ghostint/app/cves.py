"""Últimas CVEs publicadas (NVD API 2.0) cruzadas com o catálogo KEV da CISA (exploração ativa conhecida).

URLs fixas; JSON validado campo a campo; ID da CVE validado por regex antes de virar link; texto truncado.
"""
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx

from .config import settings

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
MAX_BYTES = 12_000_000
TTL = 30 * 60
KEV_TTL = 6 * 3600
SEV_PT = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Média", "LOW": "Baixa", "NONE": "Nenhuma"}
_cache: dict = {}


def _cut(s, n):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


async def _json(client: httpx.AsyncClient, url: str, headers=None, params=None) -> dict:
    buf = bytearray()
    async with client.stream("GET", url, headers=headers, params=params) as r:
        if r.status_code in (403, 429):
            raise ValueError("limite de requisições da fonte atingido, tente em alguns minutos")
        if r.status_code != 200:
            raise ValueError(f"HTTP {r.status_code}")
        async for ch in r.aiter_bytes():
            buf += ch
            if len(buf) > MAX_BYTES:
                raise ValueError("resposta grande demais")
    import json
    try:
        j = json.loads(bytes(buf))
    except ValueError:
        raise ValueError("resposta não é JSON")
    if not isinstance(j, dict):
        raise ValueError("formato inesperado")
    return j


def _cvss(metrics: dict) -> tuple:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in (metrics or {}).get(key) or []:
            d = (m or {}).get("cvssData") or {}
            score = d.get("baseScore")
            sev = (d.get("baseSeverity") or (m or {}).get("baseSeverity") or "").upper()
            if isinstance(score, (int, float)):
                return float(score), sev if sev in SEV_PT else None, key.replace("cvssMetric", "CVSS ").replace("V", "v", 1)
    return None, None, None


def parse_nvd(j: dict) -> list:
    out = []
    for v in j.get("vulnerabilities") or []:
        c = (v or {}).get("cve") or {}
        cid = c.get("id")
        if not isinstance(cid, str) or not CVE_RE.match(cid):
            continue
        desc = next((d.get("value") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        score, sev, ver = _cvss(c.get("metrics"))
        pub = c.get("published")
        if isinstance(pub, str) and pub and not re.search(r"(Z|[+-]\d\d:\d\d)$", pub):
            pub += "Z"  # o NVD publica em UTC sem indicar o fuso
        out.append({"id": cid, "published": pub if isinstance(pub, str) else None, "description": _cut(desc, 420), "score": score,
                    "severity": sev, "cvss_version": ver, "status": c.get("vulnStatus")})
    return out


def parse_kev(j: dict) -> dict:
    out = {}
    for v in j.get("vulnerabilities") or []:
        cid = (v or {}).get("cveID")
        if isinstance(cid, str) and CVE_RE.match(cid):
            out[cid] = {"vendor": _cut(v.get("vendorProject"), 60), "product": _cut(v.get("product"), 80), "name": _cut(v.get("vulnerabilityName"), 140),
                        "added": v.get("dateAdded"), "due": v.get("dueDate"), "ransomware": str(v.get("knownRansomwareCampaignUse")).lower() == "known",
                        "action": _cut(v.get("requiredAction"), 200)}
    return out


async def get_cves(client_factory, days: int = 7, now: Optional[datetime] = None) -> dict:
    days = max(1, min(14, days))
    t = time.monotonic()
    hit = _cache.get(("cves", days))
    if hit and t - hit[0] < TTL:
        return {**hit[1], "cached": True}
    now = now or datetime.now(timezone.utc)
    start = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000")
    end = now.strftime("%Y-%m-%dT%H:%M:%S.000")
    headers = {"apiKey": settings.nvd_key} if settings.nvd_key else None
    async with client_factory() as c:
        nvd = await _json(c, NVD, headers=headers, params={"pubStartDate": start, "pubEndDate": end, "resultsPerPage": 2000})
        kh = _cache.get("kev")
        kev, kev_error = {}, None
        if kh and t - kh[0] < KEV_TTL:
            kev = kh[1]
        else:
            try:
                kev = parse_kev(await _json(c, KEV))
                _cache["kev"] = (t, kev)
            except (httpx.HTTPError, ValueError) as e:
                kev_error = str(e) if isinstance(e, ValueError) else "sem conexão"
                kev = kh[1] if kh else {}
    items = parse_nvd(nvd)
    for it in items:
        it["kev"] = kev.get(it["id"])
    items.sort(key=lambda x: x["published"] or "", reverse=True)
    kev_recent = sorted(({"id": k, **v} for k, v in kev.items()), key=lambda x: x["added"] or "", reverse=True)[:8]
    data = {"items": items, "total": int(nvd.get("totalResults") or len(items)), "days": days, "kev_recent": kev_recent,
            "kev_error": kev_error, "fetched_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "truncated": int(nvd.get("totalResults") or 0) > len(items)}
    _cache[("cves", days)] = (t, data)
    return {**data, "cached": False}
