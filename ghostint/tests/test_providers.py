"""Testes de parsing das fontes com respostas simuladas (formato conforme a documentação de cada API)."""
import asyncio

import httpx
import pytest

from app.ioc import parse_ioc
from app.providers.abusech import MalwareBazaar, ThreatFox, URLhaus
from app.providers.base import fact, iso
from app.providers.otx import OTX
from app.providers.urlscan import UrlScan
from app.providers.virustotal import VirusTotal

UUID = "0e8f6c1a-2b3c-4d5e-8f90-a1b2c3d4e5f6"


def run(provider, raw, routes):
    """routes: lista de (substring da URL, status, json). Primeira que casar responde."""
    calls = []

    def handler(req: httpx.Request):
        calls.append(str(req.url))
        for frag, status, body in routes:
            if frag in str(req.url):
                return httpx.Response(status, json=body)
        return httpx.Response(404, json={})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await provider.safe_query(c, parse_ioc(raw))

    res = asyncio.run(go())
    return res, calls


@pytest.fixture(autouse=True)
def keys(monkeypatch):
    for k in ("VT_API_KEY", "OTX_API_KEY", "ABUSECH_API_KEY", "URLSCAN_API_KEY"):
        monkeypatch.setenv(k, "test-key")


def test_iso_normalizes_and_never_invents():
    assert iso(1700000000) == "2023-11-14T22:13:20Z"
    assert iso("2024-05-01T12:34:56.789Z") == "2024-05-01T12:34:56Z"
    assert iso("2023-01-01 10:00:00 UTC") == "2023-01-01T10:00:00Z"
    assert iso("2024-05-01") == "2024-05-01"
    assert iso("ontem") is None and iso(None) is None and iso("") is None


def test_fact_requires_valid_section_and_drops_empty_date():
    f = fact("threat", "x", "Fonte", None)
    assert "date" not in f and f["source"] == "Fonte"
    with pytest.raises(AssertionError):
        fact("opinião", "x", "Fonte")


def test_urlscan_domain():
    search = {"total": 3, "has_more": False, "results": [
        {"task": {"uuid": UUID, "time": "2026-12-01T10:00:00.000Z"}, "page": {"ip": "203.0.113.7", "domain": "evil.test", "asnname": "EVIL-AS", "url": "http://evil.test/login"}},
        {"task": {"uuid": "11111111-2222-4333-8444-555555555555", "time": "2026-10-01T10:00:00.000Z"}, "page": {"ip": "203.0.113.8", "domain": "evil.test"}},
    ]}
    detail = {"page": {"url": "http://evil.test/login", "ip": "203.0.113.7", "country": "NL", "server": "nginx", "status": "200",
                       "title": "Entrar", "tlsIssuer": "R3", "tlsValidFrom": "2026-11-20T00:00:00.000Z", "tlsValidDays": 90},
              "lists": {"domains": ["a", "b"], "ips": ["1.1.1.1"]},
              "verdicts": {"overall": {"malicious": True, "score": 100, "categories": ["phishing"], "brands": [{"name": "PayPal"}]}}}
    res, calls = run(UrlScan(), "evil.test", [("/search/", 200, search), (f"/result/{UUID}/", 200, detail)])
    assert res.status == "ok" and res.risk == 85 and res.verdict == "malicious"
    texts = " | ".join(f["text"] for f in res.facts)
    assert "3 varreduras" in texts and "203.0.113.7" in texts and "phishing" in texts and "PayPal" in texts
    assert all(f["source"] == "urlscan.io" for f in res.facts)
    assert res.extras["screenshots"][0]["url"] == f"https://urlscan.io/screenshots/{UUID}.png"
    assert "203.0.113.7" in res.extras["resolved"]
    assert any("domain" in c and "evil.test" in c for c in calls)


def test_urlscan_url_without_exact_scan_falls_back_to_domain_and_says_so():
    dom = {"total": 2, "results": [{"task": {"uuid": UUID, "time": "2026-12-01T10:00:00Z"}, "page": {"ip": "203.0.113.7"}}]}
    res, _ = run(UrlScan(), "http://evil.test/a", [("task.url", 200, {"results": [], "total": 0}), ("domain", 200, dom), ("/result/", 404, {})])
    assert res.status == "ok"
    assert "sem varredura pública" in res.facts[0]["text"]


def test_urlscan_nothing_found_is_not_found_not_clean():
    res, _ = run(UrlScan(), "nada.test", [("/search/", 200, {"results": [], "total": 0})])
    assert res.status == "not_found" and not res.facts and res.risk is None


def test_urlscan_does_not_vote_when_not_malicious():
    search = {"total": 1, "results": [{"task": {"uuid": UUID, "time": "2026-12-01T10:00:00Z"}, "page": {"ip": "1.2.3.4"}}]}
    res, _ = run(UrlScan(), "ok.test", [("/search/", 200, search), ("/result/", 200, {"page": {}, "verdicts": {"overall": {"malicious": False}}})])
    assert res.status == "ok" and res.risk is None


def test_otx_pulses():
    body = {"pulse_info": {"count": 2, "pulses": [
        {"id": "abc123", "name": "Campanha X", "author_name": "analista", "created": "2026-11-01T00:00:00", "TLP": "white",
         "adversary": "APT-Teste", "malware_families": [{"display_name": "Emotet"}], "attack_ids": [{"id": "T1059", "name": "Command and Scripting"}],
         "industries": ["Finance"], "targeted_countries": ["BR"]},
        {"id": "def456", "name": "Outro", "author_name": "x", "created": "2025-06-01T00:00:00", "malware_families": ["Qakbot"], "attack_ids": ["T1566"]},
    ]}, "validation": []}
    res, calls = run(OTX(), "evil.test", [("indicators/domain/evil.test/general", 200, body)])
    assert res.status == "ok" and res.risk == 36
    t = " | ".join(f["text"] for f in res.facts)
    assert "APT-Teste" in t and "Emotet" in t and "Qakbot" in t and "T1059" in t
    assert "sem verificação formal" in t  # fonte de qualidade variável é declarada
    assert {m["id"] for m in res.extras["mitre"]} == {"T1059", "T1566"}
    assert res.data["activity"].startswith("2026-11-01")


def test_otx_zero_pulses_is_not_found():
    res, _ = run(OTX(), "limpo.test", [("general", 200, {"pulse_info": {"count": 0, "pulses": []}})])
    assert res.status == "not_found"


def test_urlhaus_url_online():
    body = {"query_status": "ok", "url_status": "online", "threat": "malware_download", "date_added": "2026-11-30 08:00:00 UTC",
            "tags": ["Emotet"], "blacklists": {"spamhaus_dbl": "not listed", "surbl": "listed"},
            "payloads": [{"filename": "a.exe", "file_type": "exe", "signature": "Emotet", "response_sha256": "ab" * 32, "firstseen": "2026-11-30"}]}
    res, _ = run(URLhaus(), "http://evil.test/a.exe", [("/url/", 200, body)])
    assert res.status == "ok" and res.risk == 90
    t = " | ".join(f["text"] for f in res.facts)
    assert "online" in t and "surbl" in t and "spamhaus_dbl" not in t and "Emotet" in t


def test_urlhaus_host_with_no_urls_is_not_found():
    res, _ = run(URLhaus(), "ok.test", [("/host/", 200, {"query_status": "ok", "url_count": "0", "urls": []})])
    assert res.status == "not_found"


def test_urlhaus_sha1_skipped():
    res, _ = run(URLhaus(), "a" * 40, [])
    assert res.status == "skipped"


def test_urlhaus_auth_error_is_reported_not_hidden():
    res, _ = run(URLhaus(), "evil.test", [("/host/", 401, {})])
    assert res.status == "error" and "Chave" in res.error


def test_malwarebazaar():
    h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    body = {"query_status": "ok", "data": [{"sha256_hash": h, "file_name": "x.exe", "file_type": "exe", "file_size": 123, "signature": "AgentTesla",
                                           "first_seen": "2026-10-05 10:00:00", "last_seen": None, "tags": ["exe", "stealer"],
                                           "delivery_method": "email_attachment", "intelligence": {"clamav": ["Win.Trojan.X"]}}]}
    res, _ = run(MalwareBazaar(), h, [("mb-api", 200, body)])
    assert res.status == "ok" and res.risk == 90 and res.data["signature"] == "AgentTesla"
    assert any("AgentTesla" in f["text"] and f["date"].startswith("2026-10-05") for f in res.facts)
    nf, _ = run(MalwareBazaar(), h, [("mb-api", 200, {"query_status": "hash_not_found"})])
    assert nf.status == "not_found"


def test_threatfox_ip_filters_fuzzy_matches():
    rows = [{"id": "1", "ioc": "1.2.3.4:443", "ioc_type": "ip:port", "threat_type_desc": "C2", "malware_printable": "Cobalt Strike",
             "confidence_level": 90, "first_seen": "2026-09-01 00:00:00 UTC", "last_seen": None},
            {"id": "2", "ioc": "11.2.3.45:80", "malware_printable": "Outro", "confidence_level": 100, "first_seen": "2026-09-02 00:00:00 UTC"}]
    res, _ = run(ThreatFox(), "1.2.3.4", [("threatfox", 200, {"query_status": "ok", "data": rows})])
    assert res.status == "ok" and res.risk == 85
    assert "Outro" not in " ".join(f["text"] for f in res.facts) and "Cobalt Strike" in " ".join(f["text"] for f in res.facts)
    nf, _ = run(ThreatFox(), "1.2.3.4", [("threatfox", 200, {"query_status": "no_result", "data": "x"})])
    assert nf.status == "not_found"


def test_virustotal_hash_facts_and_mitre():
    h = "d" * 64
    attrs = {"last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 0, "undetected": 50}, "last_analysis_date": 1796000000,
             "first_submission_date": 1790000000, "times_submitted": 40, "meaningful_name": "x.exe", "type_description": "Win32 EXE", "size": 1000,
             "sha256": h, "popular_threat_classification": {"suggested_threat_label": "trojan.agent/foo", "popular_threat_category": [{"value": "trojan", "count": 9}]},
             "tags": ["peexe"], "sandbox_verdicts": {"Zenbox": {"category": "malicious", "malware_names": ["Agent"]}},
             "crowdsourced_yara_results": [{"rule_name": "Win_Agent", "ruleset_name": "x", "source": "y"}]}
    mitre = {"data": {"sb": {"tactics": [{"id": "TA0002", "name": "Execution", "techniques": [{"id": "T1059", "name": "Cmd"}]}]}}}
    res, _ = run(VirusTotal(), h, [("behaviour_mitre_trees", 200, mitre), ("/files/", 200, {"data": {"attributes": attrs}})])
    assert res.status == "ok" and res.risk == 100 and res.verdict == "malicious"
    by = {}
    for f in res.facts:
        by.setdefault(f["section"], []).append(f)
    assert set(by) >= {"discovery", "infrastructure", "history", "threat"}
    assert "12 engines" in by["discovery"][0]["text"] and by["discovery"][0]["date"].startswith("2026-")
    assert any("T1059" in f["text"] for f in by["threat"]) and any("trojan.agent/foo" in f["text"] for f in by["threat"])
    assert res.extras["mitre"][0]["id"] == "T1059"
    assert res.data["activity"] == iso(1790000000)


def test_no_key_provider_is_reported_unavailable(monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "")
    res, calls = run(OTX(), "evil.test", [])
    assert res.status == "no_key" and not calls and "OTX_API_KEY" in res.error
