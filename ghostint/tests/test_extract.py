import pytest
from fastapi.testclient import TestClient

from app import feeds
from app.extract import extract_iocs
from app.main import app

TEXT = """Operators used hxxps://evil-login[.]xyz/a.php and 185.220.101.5 (private 10.0.0.1 ignored). MD5 d41d8cd98f00b204e9800998ecf8427e.
C2 at update-cdn[.]top, mail bob@mail.ru. Vendors: microsoft.com, www.bleepingcomputer.com/news. setup.exe v2.1.4.5 build 3.4.5.6x"""


def vals(text, **kw):
    return {x["value"]: x for x in extract_iocs(text, **kw)}


def test_extract_refangs_and_filters_noise():
    r = vals(TEXT)
    assert set(r) == {"d41d8cd98f00b204e9800998ecf8427e", "185.220.101.5", "https://evil-login.xyz/a.php", "update-cdn.top"}
    assert r["https://evil-login.xyz/a.php"]["defanged"] == "hxxps[://]evil-login[.]xyz/a[.]php"
    assert r["185.220.101.5"]["type"] == "ip" and r["update-cdn.top"]["type"] == "domain"


def test_extract_counts_orders_and_caps():
    out = extract_iocs("evil.top evil.top " + "a" * 64 + " " + " ".join(f"d{i}.xyz" for i in range(100)))
    assert out[0]["type"] == "hash"
    assert next(x for x in out if x["value"] == "evil.top")["count"] == 2
    assert len(out) <= 60


def test_extract_ignore_hosts():
    assert vals("see https://news.test/x and bad.top", ignore_hosts=("news.test",)).keys() == {"bad.top"}


def test_news_items_carry_id_and_iocs():
    its = feeds.parse(b"""<rss><channel><item><title>Ransomware attack uses evil-c2[.]top</title><link>https://n.example/a</link>
<description>C2 185.220.101.5</description></item></channel></rss>""", "X")
    assert len(its[0]["id"]) == 12 and {i["value"] for i in its[0]["iocs"]} == {"evil-c2.top", "185.220.101.5"}


def test_article_host_allowlist():
    assert feeds._allowed_host("www.bleepingcomputer.com") and feeds._allowed_host("therecord.media")
    assert not feeds._allowed_host("evilbleepingcomputer.com") and not feeds._allowed_host("169.254.169.254")
    assert not feeds._allowed_host("bleepingcomputer.com.evil.test")


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    feeds._articles.clear()
    feeds._cache.update(ts=1e12, data={"items": [{"id": "abc123abc123", "title": "T", "link": "https://www.bleepingcomputer.com/x", "source": "BC"}]})
    with TestClient(app) as c:
        yield c
    feeds._cache.update(ts=0.0, data=None)


def test_article_endpoint_extracts_without_touching_user_urls(api, monkeypatch):
    async def fake(url):
        assert url == "https://www.bleepingcomputer.com/x"  # a URL vem do cache do servidor, nunca do cliente
        return "<html><script>evil.top</script><p>C2: hxxp://bad-host[.]xyz/p and 185.220.101.5</p><a>www.bleepingcomputer.com</a></html>"
    monkeypatch.setattr(feeds, "_fetch_article", fake)
    r = api.get("/api/news/abc123abc123/iocs").json()
    assert {i["value"] for i in r["iocs"]} == {"http://bad-host.xyz/p", "185.220.101.5"}


def test_article_endpoint_rejects_bad_or_unknown_id(api):
    assert api.get("/api/news/..%2f..%2fetc/iocs").status_code in (404, 422)
    assert api.get("/api/news/ZZZ/iocs").status_code == 422
    assert api.get("/api/news/ffffffffffff/iocs").status_code == 404


def test_extract_endpoint(api):
    r = api.post("/api/extract", json={"text": "C2 bad[.]top"}).json()
    assert r["iocs"][0]["value"] == "bad.top"
    assert api.post("/api/extract", json={"text": ""}).status_code == 422


_REAL = feeds.httpx.AsyncClient


def _patch_client(monkeypatch, handler):
    real = _REAL
    monkeypatch.setattr(feeds.httpx, "AsyncClient", lambda **kw: real(transport=feeds.httpx.MockTransport(handler), **kw))


def test_fetch_article_success_and_redirect_rules(monkeypatch):
    import asyncio

    import httpx

    def ok(req):
        if req.url.path == "/hop":
            return httpx.Response(302, headers={"location": "https://www.bleepingcomputer.com/final"})
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>hello</p>")
    _patch_client(monkeypatch, ok)
    assert "hello" in asyncio.run(feeds._fetch_article("https://www.bleepingcomputer.com/hop"))

    def evil(req):
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest"})
    _patch_client(monkeypatch, evil)
    with pytest.raises(ValueError):
        asyncio.run(feeds._fetch_article("https://www.bleepingcomputer.com/x"))

    def loop(req):
        return httpx.Response(302, headers={"location": "https://www.bleepingcomputer.com/x"})
    _patch_client(monkeypatch, loop)
    with pytest.raises(ValueError):
        asyncio.run(feeds._fetch_article("https://www.bleepingcomputer.com/x"))

    def notfound(req):
        return httpx.Response(200, headers={"content-type": "application/pdf"}, content=b"x")
    _patch_client(monkeypatch, notfound)
    with pytest.raises(ValueError):
        asyncio.run(feeds._fetch_article("https://www.bleepingcomputer.com/x"))
