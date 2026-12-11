import pytest
from fastapi.testclient import TestClient

from app import enrich as enrich_mod
from app.main import app
from app.providers.base import Provider, ProviderResult, fact
from app.providers.virustotal import parse_mitre


class FakeVT(Provider):
    name = "VirusTotal"
    supports = ("ip", "domain", "url", "hash")
    sections = ("discovery", "infrastructure", "history", "threat")
    calls = 0

    async def query(self, client, ioc):
        FakeVT.calls += 1
        return ProviderResult(self.name, "ok", risk=90, verdict="malicious",
                              summary={"Detecções": "9 maliciosas"}, link="https://vt.example/x",
                              facts=[fact("discovery", "9 engines marcaram como malicioso.", "VirusTotal", "2026-12-01", "https://vt.example/x")],
                              extras={"mitre": [{"tactic": "Execution", "tactic_id": "TA0002", "id": "T1059", "name": "Cmd"}],
                                      "resolved": ["203.0.113.7"]})


class BrokenSource(Provider):
    name = "AbuseIPDB"
    supports = ("ip",)

    async def query(self, client, ioc):
        raise RuntimeError("boom")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    FakeVT.calls = 0
    monkeypatch.setattr(enrich_mod, "PROVIDERS", [FakeVT(), BrokenSource()])
    with TestClient(app) as c:
        yield c


def test_enrich_and_history(client):
    r = client.post("/api/enrich", json={"ioc": "hxxp://evil[.]com/a"}).json()
    assert r["type"] == "url" and r["score"] == 90 and r["level"] == "critical"
    assert r["mitre"][0]["id"] == "T1059" and r["resolved"] == ["203.0.113.7"]
    assert "hxxp" in r["defanged"]
    assert client.get("/api/history").json()[0]["ioc"] == r["ioc"]


def test_failing_source_does_not_break_lookup(client):
    r = client.post("/api/enrich", json={"ioc": "8.8.4.4"}).json()
    statuses = {p["provider"]: p["status"] for p in r["providers"]}
    assert statuses == {"VirusTotal": "ok", "AbuseIPDB": "error"}
    assert r["cacheable"] is False  # com erro, não vira cache


def test_cache_and_repeat_detection(client):
    first = client.post("/api/enrich", json={"ioc": "example.org"}).json()
    second = client.post("/api/enrich", json={"ioc": "example.org"}).json()
    assert first["cached"] is False and second["cached"] is True
    assert FakeVT.calls == 1
    assert first["repeat"]["count"] == 0 and second["repeat"]["count"] == 1
    forced = client.post("/api/enrich", json={"ioc": "example.org", "force": True}).json()
    assert forced["cached"] is False and forced["repeat"]["count"] == 2 and FakeVT.calls == 2


def test_invalid_ioc_422(client):
    r = client.post("/api/enrich", json={"ioc": "192.168.0.1"})
    assert r.status_code == 422 and "privado" in r.json()["detail"]


def test_bulk_mixed(client):
    items = client.post("/api/bulk", json={"iocs": ["example.net", "lixo", "example.net"]}).json()
    assert len(items) == 2
    assert items[0]["ok"] and not items[1]["ok"]


def test_exports_and_delete(client):
    r = client.post("/api/enrich", json={"ioc": "example.com"}).json()
    md = client.get(f"/api/history/{r['id']}/export?format=md")
    assert "Ghostint — briefing de IOC" in md.text and "T1059" in md.text
    assert "**[FATO]** 9 engines marcaram como malicioso. — _VirusTotal, 01-12-2026_" in md.text
    assert "## 5. Threat & Campaign Correlation" in md.text and "Sem vestígios" in md.text and "## Investigation Paths" in md.text
    assert client.get(f"/api/history/{r['id']}/export?format=json").json()["ioc"] == "example.com"
    csv = client.get("/api/history.csv").text
    assert "example.com" in csv
    assert client.delete(f"/api/history/{r['id']}").status_code == 200
    assert client.get(f"/api/history/{r['id']}").status_code == 404


def test_stats_and_index(client):
    client.post("/api/enrich", json={"ioc": "example.com"})
    client.post("/api/enrich", json={"ioc": "example.com", "force": True})
    s = client.get("/api/stats").json()
    assert s["total"] == 2 and s["unique"] == 1 and s["top_repeated"][0]["n"] == 2
    assert "Ghostint" in client.get("/").text


def test_parse_mitre_dedup():
    payload = {"data": {"sb1": {"tactics": [{"id": "TA1", "name": "Exec", "techniques": [{"id": "T1", "name": "a"}, {"id": "T1", "name": "a"}]}]}}}
    assert len(parse_mitre(payload)) == 1


def test_result_has_briefing_and_screenshot_fields(client):
    r = client.post("/api/enrich", json={"ioc": "example.com"}).json()
    assert r["briefing_version"] == 3 and len(r["briefing"]["sections"]) == 4
    assert r["briefing"]["sections"][0]["facts"][0]["source"] == "VirusTotal"
    assert r["screenshots"] == []


def test_old_cached_result_without_briefing_is_not_reused(client):
    from app import db
    client.post("/api/enrich", json={"ioc": "example.org"})
    old = db.latest_cacheable("example.org", 6)["result"]
    old.pop("briefing"); old.pop("briefing_version")
    old["created_at"] = db.now_iso()
    db.save(old)
    again = client.post("/api/enrich", json={"ioc": "example.org"}).json()
    assert again["cached"] is False and "briefing" in again


def test_cache_ignored_when_set_of_configured_sources_changes(client, monkeypatch):
    client.post("/api/enrich", json={"ioc": "example.net"})
    monkeypatch.setattr(enrich_mod, "_fingerprint", lambda ioc: ["VirusTotal", "NovaFonte"])
    assert client.post("/api/enrich", json={"ioc": "example.net"}).json()["cached"] is False


def test_capabilities_and_favicon(client, monkeypatch):
    monkeypatch.setenv("URLSCAN_API_KEY", "")
    assert client.get("/api/capabilities").json()["urlscan_submit"] is False
    assert client.get("/favicon.ico").status_code == 200
    assert client.get("/static/favicon.png").status_code == 200


def test_urlscan_submit_and_poll(client, monkeypatch):
    import httpx
    from app import main
    uuid = "0e8f6c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6"
    seen = []

    def handler(req):
        seen.append((req.method, str(req.url), req.headers.get("api-key"), req.content))
        if req.method == "POST":
            return httpx.Response(200, json={"uuid": uuid})
        return httpx.Response(404, json={}) if len(seen) < 3 else httpx.Response(200, json={"page": {"url": "http://x", "ip": "1.2.3.4"}, "verdicts": {"overall": {"malicious": True, "score": 90}}})

    real = httpx.AsyncClient
    monkeypatch.setattr(main.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setenv("URLSCAN_API_KEY", "k")
    assert client.get("/api/capabilities").json() == {"urlscan_submit": True, "urlscan_visibility": "unlisted"}
    r = client.post("/api/urlscan/submit", json={"url": "hxxp://evil[.]test/a"})
    assert r.status_code == 200 and r.json()["screenshot"] == f"https://urlscan.io/screenshots/{uuid}.png"
    assert seen[0][2] == "k" and b'"visibility":"unlisted"' in seen[0][3].replace(b" ", b"") and b"http://evil.test/a" in seen[0][3]
    assert client.get(f"/api/urlscan/scan/{uuid}").json() == {"status": "pending"}
    done = client.get(f"/api/urlscan/scan/{uuid}").json()
    assert done["status"] == "done" and done["malicious"] is True
    assert client.get("/api/urlscan/scan/nao-e-uuid").status_code == 422
    assert client.post("/api/urlscan/submit", json={"url": "8.8.8.8"}).status_code == 422


def test_urlscan_submit_requires_key(client, monkeypatch):
    monkeypatch.setenv("URLSCAN_API_KEY", "")
    assert client.post("/api/urlscan/submit", json={"url": "http://evil.test"}).status_code == 400


def test_security_headers_and_host_check(client):
    r = client.get("/")
    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert client.get("/api/stats").headers["cache-control"] == "no-store"
    from fastapi.testclient import TestClient
    from app.main import app
    assert TestClient(app, base_url="http://attacker.example").get("/api/stats").status_code == 400


def test_providers_page_data_never_exposes_key_values(client, monkeypatch):
    from app.config import settings
    monkeypatch.setenv("VT_API_KEY", "SEGREDO-SUPER-SECRETO-123")
    body = client.get("/api/providers").text
    assert "SEGREDO-SUPER-SECRETO-123" not in body and "env_var" in body


def test_result_has_graph_and_ticket(client):
    r = client.post("/api/enrich", json={"ioc": "example.com"}).json()
    assert r["graph"]["root"] == "domain:example.com" and r["graph"]["nodes"]
    assert r["summary_text"].startswith("Em ") and "—" not in r["summary_text"]
    assert "executive_summary_safe" in r["briefing"] and "topics_text" in r["briefing"]


# ----------------------------------------------------------------- endurecimento
def test_cross_origin_writes_are_blocked_but_same_origin_works(client):
    body = {"ioc": "8.8.4.4"}
    assert client.post("/api/enrich", json=body, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/enrich", json=body, headers={"Origin": "http://localhost:3000", "Host": "localhost:8000"}).status_code == 403  # outra porta
    assert client.post("/api/enrich", json=body, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/api/enrich", json=body, headers={"Origin": "null"}).status_code == 403
    assert client.delete("/api/history/1", headers={"Origin": "https://evil.example"}).status_code == 403
    ok = client.post("/api/enrich", json=body, headers={"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"})
    assert ok.status_code == 200
    assert client.get("/api/stats", headers={"Origin": "https://evil.example"}).status_code == 200  # leitura segue o SOP, sem CORS


def test_api_docs_are_not_exposed_and_text_plain_bodies_are_rejected(client):
    for p in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(p).status_code == 404
    assert client.post("/api/extract", content='{"text":"x.top"}', headers={"Content-Type": "text/plain"}).status_code == 422


def test_markdown_export_neutralizes_third_party_markup(client):
    from app import reports
    r = {"score": 90, "level": "high", "defanged": "evil[.]test", "type": "domain", "created_at": "2026-12-08T10:00:00Z",
         "recommendation": "x", "providers": [{"provider": "Src", "status": "ok", "summary": {"Título": "![t](http://attacker.test/p.png) [click](javascript:alert(1)) <img src=x onerror=1>"}}],
         "briefing": None}
    md = reports.to_markdown(r)
    import re
    assert not re.search(r"(?<!\\)!\[", md) and not re.search(r"(?<!\\)<img", md) and not re.search(r"(?<!\\)\[click\]", md)
    assert "\\!\\[t\\]" in md
    assert reports._url("javascript:alert(1)") == "" and reports._url("https://ok.test/a") == "https://ok.test/a"
