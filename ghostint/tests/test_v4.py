import re
from datetime import datetime, timezone

from app import briefing, fmt, graph, scoring, ticket
from app.ioc import defang_value, parse_ioc
from app.providers.base import ProviderResult, fact, rel

NOW = datetime(2026, 12, 9, 19, 46, tzinfo=timezone.utc)  # 16h46 em Brasília
ALL = ["discovery", "infrastructure", "history", "threat"]


def R(name, **kw):
    kw.setdefault("sections", ALL)
    kw.setdefault("status", "ok")
    return ProviderResult(name, **kw)


def full(raw, results, repeat=None):
    ioc = parse_ioc(raw)
    sc = scoring.compute([r.to_dict() for r in results if r.status != "skipped"])
    d = defang_value(ioc.value, ioc.type)
    res = {"ioc": ioc.value, "defanged": d, "type": ioc.type, "score": sc["score"], "level": sc["level"],
           "recommendation": sc["recommendation"], "providers": [r.to_dict() for r in results], "repeat": repeat or {},
           "briefing": briefing.build(ioc, results, sc, d, NOW)}
    return ioc, res


# ----------------------------------------------------------------- datas
def test_br_dates_and_utc_minus_3():
    assert fmt.br("2026-12-09") == "09-12-2026"
    assert fmt.br("2026-12-09T02:30:00Z") == "08-12-2026 23:30"  # virou o dia anterior em Brasília
    assert fmt.data_extenso("2026-03-05") == "5 de março de 2026"
    assert fmt.extenso(NOW) == "9 de dezembro de 2026 às 16h46, horário de Brasília"


# ----------------------------------------------------------------- resumo executivo
def test_executive_summary_plain_on_screen_and_defanged_for_copy():
    f = [fact("discovery", "Contato com http://evil.test/a registrado.", "ThreatFox", "2026-12-01T12:00:00Z")]
    _, r = full("http://evil.test/a", [R("ThreatFox", risk=85, verdict="malicious", facts=f)])
    b = r["briefing"]
    assert "http://evil.test/a" in " ".join(b["executive_summary"])
    safe = " ".join(b["executive_summary_safe"])
    assert "http://evil.test" not in safe and "hxxp" in safe
    assert "01-12-2026 09:00" in safe and "horário de Brasília" in safe


def test_key_facts_one_per_source_malicious_first_and_nothing_dropped():
    fs_vt = [fact("threat", f"vt {i}", "VirusTotal") for i in range(3)]
    fs_tf = [fact("threat", "tf 0", "ThreatFox")]
    _, r = full("evil.test", [R("VirusTotal", risk=0, verdict="clean", facts=fs_vt), R("ThreatFox", risk=85, verdict="malicious", facts=fs_tf)])
    th = next(s for s in r["briefing"]["sections"] if s["key"] == "threat")
    assert len(th["facts"]) == 4
    assert [f["source"] for f in th["facts"] if f["key"]] == ["ThreatFox", "VirusTotal"]
    assert th["facts"][0]["source"] == "ThreatFox"
    assert sum(1 for f in th["facts"] if not f["key"]) == 2


def test_hypotheses_are_one_sentence_without_symbols():
    _, r = full("evil.test", [R("VirusTotal", risk=100, verdict="malicious", data={"creation": "2026-12-01"}),
                              R("ThreatFox", risk=85, verdict="malicious", data={"malware": ["Cobalt Strike"]})])
    hs = [h for s in r["briefing"]["sections"] for h in s["hypotheses"]]
    assert hs
    for h in hs:
        assert not re.search(r"[():;—–\-]", h["text"]), h["text"]


def test_topics_text_for_copy_is_defanged():
    f = [fact("discovery", "Visto em evil.test pela fonte.", "ThreatFox", "2026-12-01")]
    _, r = full("evil.test", [R("ThreatFox", risk=85, verdict="malicious", facts=f)])
    t = r["briefing"]["topics_text"]
    assert "1. Ghostint Intelligence Assessment" in t and "2. Historical Behavior" in t and "3. Initial Discovery" in t and "evil[.]test" in t and "evil.test" not in t.replace("evil[.]test", "")


# ----------------------------------------------------------------- resumo para ticket
def _only_defanged_has_symbols(text, defanged):
    rest = text.replace(defanged, "")
    return not re.search(r"[^\w\s.,]", rest)


def test_ticket_is_prose_without_dashes_or_symbols_except_defanged_ioc():
    f = [fact("discovery", "12 engines maliciosas e 1 suspeita (VT) — ver https://x.test/a?b=1; 50%.", "VirusTotal", "2026-12-08T10:00:00Z"),
         fact("threat", "Rotulado como Cobalt-Strike & afins.", "ThreatFox", "2026-12-01")]
    ioc, r = full("http://evil.test/a-b", [R("VirusTotal", risk=100, verdict="malicious", facts=f),
                                           R("ThreatFox", risk=85, verdict="malicious", facts=f[1:]),
                                           R("OTX", status="no_key", error="chave ausente")],
                  repeat={"count": 2, "first_seen": "2026-11-30T10:00:00Z"})
    txt = ticket.build(r, NOW)
    assert r["defanged"] in txt
    assert _only_defanged_has_symbols(txt, r["defanged"]), txt
    assert "9 de dezembro de 2026 às 16h46, horário de Brasília" in txt
    assert "Segundo VirusTotal em 8 de dezembro de 2026" in txt
    assert "já havia sido consultado 2 vezes" in txt and "30 de novembro de 2026" in txt
    assert "Não foi possível consultar OTX" in txt
    assert "—" not in txt and " - " not in txt


def test_ticket_without_facts_says_no_traces_and_low_closes_alert():
    _, r = full("8.8.4.4", [R("VirusTotal", status="not_found", risk=None)])
    txt = ticket.build(r, NOW)
    assert "não há vestígios" in txt


def test_ticket_low_risk_states_limit_without_telling_to_close():
    f = [fact("discovery", "0 malicioso entre 70 engines.", "VirusTotal", "2026-12-08")]
    _, r = full("8.8.4.4", [R("VirusTotal", risk=0, verdict="clean", facts=f)])
    txt = ticket.build(r, NOW)
    assert "não prova" in txt and "cabe ao analista" in txt and "encerrado" not in txt and "risco calculado foi 0 de 100" in txt


# ----------------------------------------------------------------- grafo
def test_graph_edges_have_sources_and_url_derives_host():
    ioc = parse_ioc("http://evil.test/a")
    sc = scoring.compute([{"provider": "X", "status": "ok", "risk": 90}])
    res = [R("VirusTotal", relations=[rel(("domain", "evil.test"), ("ip", "203.0.113.7"), "resolve para", "VirusTotal", "2026-12-01T00:00:00Z"),
                                      rel(("ip", "203.0.113.7"), ("asn", "AS64500", "AS64500 Exemplo"), "pertence a", "VirusTotal")]),
           R("DNS", relations=[rel(("domain", "evil.test"), ("ip", "203.0.113.7"), "resolve para", "DNS")]),
           R("OTX", status="error", relations=[rel(("url", "http://evil.test/a"), ("actor", "Falso"), "x", "OTX")])]
    g = graph.build(ioc, res, sc)
    ids = {n["id"] for n in g["nodes"]}
    assert g["root"] == "url:http://evil.test/a" and {"domain:evil.test", "ip:203.0.113.7", "asn:AS64500"} <= ids
    assert "actor:Falso" not in ids  # fonte com erro não contribui
    e = next(e for e in g["edges"] if e["label"] == "resolve para")
    assert sorted(e["sources"]) == ["DNS", "VirusTotal"] and e["date"].startswith("2026-12-01")
    local = next(e for e in g["edges"] if e["label"] == "hospedado em")
    assert local["sources"] == ["análise local"]
    assert all(e["sources"] for e in g["edges"])
    assert next(n for n in g["nodes"] if n["root"])["level"] == "critical"


def test_graph_is_capped_and_reports_truncation():
    ioc = parse_ioc("evil.test")
    rels = [rel(("domain", "evil.test"), ("ip", f"10.0.{i // 250}.{i % 250 + 1}"), "resolve para", "VirusTotal") for i in range(100)]
    g = graph.build(ioc, [R("VirusTotal", relations=rels)], scoring.compute([]))
    assert len(g["nodes"]) == graph.MAX_NODES and g["truncated"] == 101 - graph.MAX_NODES
    ids = {n["id"] for n in g["nodes"]}
    assert all(e["a"] in ids and e["b"] in ids for e in g["edges"])


# ----------------------------------------------------------------- reputação x confiança x histórico
def test_reputation_and_confidence_are_separate_and_history_flags_low_reputation():
    old = [fact("history", "Registrado no passado.", "ThreatFox", "2025-01-10")]
    _, r = full("evil.test", [R("VirusTotal", risk=0, verdict="clean", data={"mal": 0, "sus": 0}, facts=[fact("discovery", "0 engines.", "VirusTotal", "2026-12-08")]),
                              R("ThreatFox", risk=None, verdict=None, data={"listed": True, "activity": "2025-01-10"}, facts=old)])
    a = r["briefing"]["assessment"]
    assert a["reputation"]["level"] == "low" and a["confidence"] in ("alta", "média", "baixa")
    assert a["historical"]["relevant"] and a["historical"]["items"][0]["source"] == "ThreatFox"
    hs = [h["text"] for s in r["briefing"]["sections"] for h in s["hypotheses"]]
    assert any("reputação atual é baixa" in h for h in hs)


def test_confidence_drops_with_conflict_and_missing_sources():
    _, r = full("evil.test", [R("VirusTotal", risk=100, verdict="malicious"), R("AbuseIPDB", risk=0, verdict="clean"),
                              R("OTX", status="error", error="falhou"), R("GreyNoise", status="no_key", error="sem chave")])
    a = r["briefing"]["assessment"]
    assert a["confidence"] in ("baixa", "média") and any(not x["ok"] for x in a["confidence_factors"])
    _, r2 = full("evil.test", [R("VirusTotal", risk=100, verdict="malicious", facts=[fact("discovery", "x", "VirusTotal", "2026-12-08")]),
                               R("ThreatFox", risk=85, verdict="malicious"), R("URLhaus", risk=90, verdict="malicious")])
    assert r2["briefing"]["assessment"]["confidence"] == "alta"
    _, r3 = full("evil.test", [R("VirusTotal", status="not_found")])
    assert r3["briefing"]["assessment"]["confidence"] == "sem dados"


# ----------------------------------------------------------------- sem vereditos
FORBIDDEN = ("bloque", "encerr", "isole", "isolar", "conter ", "tratar como", "recomenda", "abrir inciden", "falso positivo",
             "priorit", "deve ser", "descart", "confirmado", "escal")


def _texts(r):
    b = r["briefing"]
    out = [b["assessment"]["recommendation"], r["recommendation"], ticket.build(r, NOW), b["topics_text"], *b["executive_summary"],
           *b["executive_summary_safe"]]
    for s in b["sections"]:
        out += [h["text"] for h in s["hypotheses"]] + [s["subtitle"], s.get("empty_note") or ""]
    for st in b["next_steps"]:
        out += [st["title"], st["detail"]]
    out += [h["text"] for h in b["assessment"].get("historical", {}).get("items", [])]
    return out


def test_no_verdict_language_at_any_level_or_ioc_type():
    cases = []
    for ioc, risk, verdict in (("8.8.4.4", 95, "malicious"), ("8.8.4.4", 65, "malicious"), ("8.8.4.4", 35, "suspicious"),
                               ("8.8.4.4", 0, "clean"), ("evil.test", 90, "malicious"), ("http://203.0.113.9/dl/a.exe", 80, "malicious"),
                               ("d41d8cd98f00b204e9800998ecf8427e", 90, "malicious")):
        f = [fact("discovery", "texto de fonte", "VirusTotal", "2026-12-08")]
        cases.append(full(ioc, [R("VirusTotal", risk=risk, verdict=verdict, facts=f), R("AbuseIPDB", risk=0, verdict="clean")]))
        cases.append(full(ioc, [R("VirusTotal", risk=risk, verdict=verdict, facts=f), R("ThreatFox", risk=risk, verdict=verdict)]))
    cases.append(full("8.8.8.8", [R("GreyNoise", risk=0, verdict="benign", benign=True, data={"riot": True, "name": "Google Public DNS"})]))
    cases.append(full("8.8.4.4", []))
    for _, r in cases:
        for t in _texts(r):
            low = t.lower()
            assert not any(w in low for w in FORBIDDEN), t
