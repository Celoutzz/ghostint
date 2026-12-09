import asyncio

import httpx
import pytest

from app import cves, feeds

RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>LockBit affiliate claims ransomware attack on hospital</title><link>https://news.example/a</link>
<description>&lt;p&gt;Data <b>stolen</b>&lt;/p&gt; <script>alert(1)</script></description><pubDate>Tue, 08 Dec 2026 12:00:00 GMT</pubDate></item>
<item><title>Product launch: new dashboard</title><link>https://news.example/b</link><description>Nice features</description><pubDate>Tue, 08 Dec 2026 10:00:00 GMT</pubDate></item>
<item><title>Malware campaign hits banks</title><link>javascript:alert(1)</link><description>x</description></item>
<item><title>Zero-day actively exploited in VPN</title><link>http://insecure.example/c</link><description>x</description></item>
</channel></rss>"""
ATOM = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Phishing kit targets Brazilian users</title>
<link href="https://atom.example/1"/><summary>Scam wave</summary><updated>2026-12-07T09:30:00Z</updated></entry></feed>"""
BOMB = b"""<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;">]><rss><channel><item><title>&c;</title><link>https://x.example/</link></item></channel></rss>"""


def test_parse_rss_strips_html_drops_non_https_and_non_relevant():
    its = feeds.parse(RSS, "X")
    titles = [i["title"] for i in its]
    assert len(its) == 2 and all(i["link"].startswith("https://") for i in its)
    a = its[0]
    assert "<" not in a["summary"] and "<script" not in a["summary"] and a["summary"].startswith("Data")
    assert a["category"] == "ransomware" and a["date"] == "2026-12-08T12:00:00Z"
    assert next(i for i in its if "Product" in i["title"])["relevant"] is False
    assert not any("javascript" in i["link"] for i in its)


def test_parse_atom_and_category():
    its = feeds.parse(ATOM, "A")
    assert its[0]["link"] == "https://atom.example/1" and its[0]["category"] == "phishing" and its[0]["date"] == "2026-12-07T09:30:00Z"


def test_xml_entity_bomb_is_rejected():
    with pytest.raises(ValueError):
        feeds.parse(BOMB, "X")


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_fetch_all_tolerates_failures_and_filters_irrelevant():
    def h(req):
        host = req.url.host
        if "hackernews" in req.url.path.lower() or "TheHackersNews" in str(req.url):
            return httpx.Response(200, content=RSS)
        if "bleepingcomputer" in host:
            return httpx.Response(200, content=ATOM)
        if "krebs" in host:
            return httpx.Response(500)
        return httpx.Response(200, content=b"<html>not xml")
    async def go():
        async with _client(h) as c:
            return await feeds.fetch_all(c)
    d = asyncio.run(go())
    assert [i["title"][:8] for i in d["items"]][0] in ("LockBit ", "Phishing")
    assert any(s["name"] == "Krebs on Security" and not s["ok"] for s in d["sources"])
    assert any(s["ok"] for s in d["sources"]) and d["dropped"] >= 1
    assert all(i["link"].startswith("https://") for i in d["items"])
    assert {c["key"] for c in d["categories"]} >= {"ransomware", "phishing"}


def test_oversized_feed_is_refused():
    big = b"<rss>" + b"a" * (feeds.MAX_BYTES + 10)
    async def go():
        async with _client(lambda r: httpx.Response(200, content=big)) as c:
            return await feeds._fetch(c, "https://x.example/f")
    with pytest.raises(ValueError):
        asyncio.run(go())


NVD = {"totalResults": 3, "vulnerabilities": [
    {"cve": {"id": "CVE-2026-1111", "published": "2026-12-08T10:00:00.000", "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Remote code execution <b>bug</b>"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
    {"cve": {"id": "CVE-2026-2222", "published": "2026-12-07T10:00:00.000", "descriptions": [{"lang": "en", "value": "Low thing"}], "metrics": {}}},
    {"cve": {"id": "../../evil", "published": "2026-12-07T10:00:00.000", "descriptions": []}}]}
KEV = {"vulnerabilities": [{"cveID": "CVE-2026-1111", "vendorProject": "Acme", "product": "VPN", "vulnerabilityName": "Acme VPN RCE", "dateAdded": "2026-12-08",
                            "dueDate": "2026-12-29", "knownRansomwareCampaignUse": "Known", "requiredAction": "Patch"},
                           {"cveID": "bad id", "vendorProject": "x"}]}


def test_cves_join_with_kev_and_reject_bad_ids():
    def h(req):
        return httpx.Response(200, json=NVD if "nvd.nist.gov" in req.url.host else KEV)
    cves._cache.clear()
    d = asyncio.run(cves.get_cves(lambda: _client(h), 7))
    assert [i["id"] for i in d["items"]] == ["CVE-2026-1111", "CVE-2026-2222"]  # id inválido descartado
    top = d["items"][0]
    assert top["published"].endswith("Z") and top["score"] == 9.8 and top["severity"] == "CRITICAL" and top["kev"]["ransomware"] is True and "bug" in top["description"]
    assert d["items"][1]["score"] is None and d["items"][1]["kev"] is None
    assert d["kev_recent"][0]["id"] == "CVE-2026-1111" and len(d["kev_recent"]) == 1


def test_cves_kev_failure_does_not_break_list_and_rate_limit_message():
    def h(req):
        if "nvd.nist.gov" in req.url.host:
            return httpx.Response(200, json=NVD)
        return httpx.Response(503)
    cves._cache.clear()
    d = asyncio.run(cves.get_cves(lambda: _client(h), 3))
    assert d["items"] and d["kev_error"]
    cves._cache.clear()
    with pytest.raises(ValueError, match="limite"):
        asyncio.run(cves.get_cves(lambda: _client(lambda r: httpx.Response(429)), 3))


def test_news_endpoint_respects_flag_and_serves_cached(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main
    from app.config import settings
    async def fake(factory, refresh=False):
        return {"items": [], "sources": [], "categories": [], "per_day": {}, "dropped": 0, "fetched_at": "2026-12-09T00:00:00Z", "cached": False}
    monkeypatch.setattr(main.feeds, "get_news", fake)
    c = TestClient(main.app, base_url="http://localhost")
    assert c.get("/api/news").status_code == 200
    monkeypatch.setenv("ENABLE_FEEDS", "false")
    assert c.get("/api/news").status_code == 404 and c.get("/api/cves").status_code == 404
