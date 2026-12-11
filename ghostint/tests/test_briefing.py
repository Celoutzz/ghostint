from datetime import datetime, timezone

from app import briefing, scoring
from app.ioc import parse_ioc
from app.providers.base import ProviderResult, fact

NOW = datetime(2026, 12, 9, 15, 0, tzinfo=timezone.utc)
ALL = ["discovery", "infrastructure", "history", "threat"]


def R(name, status="ok", risk=None, verdict=None, facts=None, data=None, sections=ALL, error=None, benign=False, extras=None):
    return ProviderResult(name, status, risk=risk, verdict=verdict, facts=facts or [], data=data or {}, sections=sections,
                          error=error, benign=benign, extras=extras or {})


def make(raw, results):
    ioc = parse_ioc(raw)
    sc = scoring.compute([r.to_dict() for r in results if r.status != "skipped"])
    return ioc, briefing.build(ioc, results, sc, raw, NOW)


def sec(b, key):
    return next(s for s in b["sections"] if s["key"] == key)


def test_five_topics_present_in_order_and_assessment_and_steps():
    _, b = make("8.8.4.4", [R("VirusTotal", risk=0, verdict="clean")])
    assert [s["title"] for s in b["sections"]] == ["Initial Discovery", "Infrastructure Correlation", "Historical Behavior", "Threat & Campaign Correlation"]
    assert b["assessment"]["level"] == "low" and b["next_steps"] and b["executive_summary"]


def test_empty_topic_says_no_traces_and_never_invents():
    _, b = make("8.8.4.4", [R("VirusTotal", status="not_found", sections=ALL), R("GreyNoise", status="not_found")])
    th = sec(b, "threat")
    assert th["facts"] == [] and th["hypotheses"] == []
    assert "Sem vestígios" in th["empty_note"] and "VirusTotal" in th["empty_note"] and "não prova" in th["empty_note"]
    assert b["timeline"] == [] and "Nenhuma fonte consultada retornou registros" in " ".join(b["executive_summary"])


def test_unavailable_sources_are_listed_not_counted_as_clean():
    _, b = make("8.8.4.4", [R("VirusTotal", status="no_key", error="Defina VT_API_KEY"), R("AbuseIPDB", status="ok", risk=0, verdict="clean",
                                                                                          facts=[fact("discovery", "0%", "AbuseIPDB", "2026-12-01")])])
    cov = sec(b, "discovery")["coverage"]
    assert cov["unavailable"][0]["name"] == "VirusTotal" and cov["with_data"] == ["AbuseIPDB"]
    assert any("VirusTotal" in x for x in b["assessment"]["limitations"])


def test_every_fact_has_source_and_dates_are_iso_and_history_is_chronological():
    facts = [fact("history", "B", "VirusTotal", "2026-11-02"), fact("history", "sem data", "VirusTotal"), fact("history", "A", "VirusTotal", "2025-01-10")]
    _, b = make("example.org", [R("VirusTotal", risk=0, verdict="clean", facts=facts)])
    hist = sec(b, "history")["facts"]
    assert [f["text"] for f in hist] == ["A", "B", "sem data"]
    assert all(f["source"] for s in b["sections"] for f in s["facts"])
    assert [e["date"] for e in b["timeline"]] == ["2025-01-10", "2026-11-02"]


def test_single_source_malicious_hypothesis_is_labeled_with_basis():
    _, b = make("8.8.4.4", [R("VirusTotal", risk=60, verdict="malicious"), R("AbuseIPDB", risk=0, verdict="clean"), R("GreyNoise", risk=None, verdict="unknown")])
    hs = sec(b, "discovery")["hypotheses"]
    assert len(hs) == 1 and hs[0]["confidence"] == "média" and set(hs[0]["basis"]) == {"VirusTotal", "AbuseIPDB"}
    assert any("Comparar com outra fonte" in s["title"] for s in b["next_steps"])


def test_convergence_hypothesis():
    _, b = make("8.8.4.4", [R("VirusTotal", risk=90, verdict="malicious"), R("ThreatFox", risk=85, verdict="malicious")])
    h = sec(b, "discovery")["hypotheses"][0]
    assert h["confidence"] == "alta" and "2 fontes" in h["text"]


def test_ip_noise_riot_hosting_tor():
    _, b = make("8.8.4.4", [R("GreyNoise", risk=35, verdict="noise", data={"noise": True, "riot": False}),
                            R("AbuseIPDB", risk=30, verdict="suspicious", data={"reports": 40, "usage_type": "Data Center/Web Hosting/Transit", "is_tor": True})])
    assert any("varrendo a internet" in h["text"] for h in sec(b, "discovery")["hypotheses"])
    inf = " ".join(h["text"] for h in sec(b, "infrastructure")["hypotheses"])
    assert "infraestrutura compartilhada" in inf and "Tor" in inf
    _, b2 = make("8.8.8.8", [R("GreyNoise", risk=0, verdict="benign", benign=True, data={"riot": True, "name": "Google Public DNS"})])
    assert "Google Public DNS" in sec(b2, "discovery")["hypotheses"][0]["text"]


def test_new_domain_hypotheses_depend_on_detections():
    _, b = make("novo.test", [R("VirusTotal", risk=40, verdict="suspicious", data={"creation": "2026-12-01T00:00:00Z", "sus": 3, "mal": 0})])
    h = sec(b, "infrastructure")["hypotheses"][0]
    assert "8 dia" in h["text"] and h["confidence"] == "média"
    _, b2 = make("novo.test", [R("VirusTotal", risk=0, verdict="clean", data={"creation": "2026-12-01T00:00:00Z", "sus": 0, "mal": 0})])
    assert sec(b2, "infrastructure")["hypotheses"][0]["confidence"] == "baixa"
    _, b3 = make("antigo.test", [R("VirusTotal", risk=0, verdict="clean", data={"creation": "2015-01-01T00:00:00Z"})])
    assert sec(b3, "infrastructure")["hypotheses"] == []


def test_url_specific_rules_and_queries_are_escaped():
    ioc, b = make('http://203.0.113.9/dl/payload.exe?b="x"&c=1', [R("VirusTotal", risk=0, verdict="clean")])
    assert '"x"' in ioc.value
    t = " ".join(h["text"] for s in b["sections"] for h in s["hypotheses"])
    assert "aponta direto para um IP" in t and "executável" in t
    q = next(s for s in b["next_steps"] if s["queries"])["queries"]
    email = next(x["text"] for x in q if "EmailUrlInfo" in x["text"])
    assert '?b=\\"x\\"&c=1"' in email and '=\"x\"&' not in email.replace('\\"', "")


def test_hash_queries_use_right_column_per_algorithm():
    for raw, col in (("d41d8cd98f00b204e9800998ecf8427e", "MD5"), ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA1"), ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA256")):
        _, b = make(raw, [R("VirusTotal", risk=0, verdict="clean")])
        kql = next(s for s in b["next_steps"] if s["queries"])["queries"][0]["text"]
        assert f"| where {col} ==" in kql


def test_attribution_is_documented_as_third_party_and_hypothesis_not_fact():
    facts = [fact("threat", "Atores/grupos citados nos pulses (atribuição de terceiros, não confirmada): APT-Teste.", "OTX", None)]
    _, b = make("evil.test", [R("OTX", risk=28, verdict="unknown", facts=facts, data={"adversaries": ["APT-Teste"], "families": ["Emotet"]})])
    th = sec(b, "threat")
    assert th["facts"][0]["source"] == "OTX"
    assert "continua sendo hipótese" in th["hypotheses"][0]["text"] and th["hypotheses"][0]["confidence"] == "baixa"


def test_recent_activity_uses_declared_activity_not_analysis_dates():
    _, b = make("8.8.4.4", [R("AbuseIPDB", risk=80, verdict="malicious", data={"activity": "2026-12-07T10:00:00Z"})])
    assert any("há 2 dia" in h["text"] for h in sec(b, "history")["hypotheses"])
    _, b2 = make("8.8.4.4", [R("AbuseIPDB", risk=80, verdict="malicious", data={"activity": "2025-01-01"})])
    assert any("inativo" in h["text"] for h in sec(b2, "history")["hypotheses"])


def test_noisy_otx_does_not_raise_score_of_clean_riot_ip():
    provs = [{"provider": "GreyNoise", "status": "ok", "risk": 0, "benign": True}, {"provider": "OTX", "status": "ok", "risk": 50, "benign": False},
             {"provider": "VirusTotal", "status": "ok", "risk": 10, "benign": False}]
    assert scoring.compute(provs)["score"] <= 15


def test_executive_summary_has_dates_sources_and_counts_hypotheses():
    facts = [fact("discovery", "12 engines marcaram como malicioso.", "VirusTotal", "2026-12-08")]
    _, b = make("evil.test", [R("VirusTotal", risk=100, verdict="malicious", facts=facts), R("ThreatFox", risk=85, verdict="malicious")])
    s = " ".join(b["executive_summary"])
    assert "09-12-2026 12:00 (horário de Brasília)" in s and "[VirusTotal, 08-12-2026]" in s and "• 12 engines" in s and "Hipóteses, não confirmadas: 1" in s
