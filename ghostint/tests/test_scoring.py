from app.scoring import compute, level_for


def P(name, risk, status="ok", benign=False):
    return {"provider": name, "status": status, "risk": risk, "benign": benign}


def test_no_data():
    r = compute([P("VirusTotal", None, "no_key"), P("AbuseIPDB", None, "error")])
    assert r["score"] is None and r["level"] == "unknown"


def test_strong_signal_not_diluted():
    r = compute([P("VirusTotal", 100), P("AbuseIPDB", 0), P("GreyNoise", 0)])
    assert r["score"] >= 80 and r["level"] == "critical"


def test_weighted_average_when_close():
    r = compute([P("VirusTotal", 40), P("AbuseIPDB", 40)])
    assert r["score"] == 40 and r["level"] == "medium"


def test_clean_is_low():
    assert compute([P("VirusTotal", 0), P("AbuseIPDB", 0)])["level"] == "low"


def test_benign_cap():
    r = compute([P("VirusTotal", 10), P("AbuseIPDB", 30), P("GreyNoise", 0, benign=True)])
    assert r["score"] <= 15


def test_benign_does_not_hide_real_malware():
    r = compute([P("VirusTotal", 90), P("GreyNoise", 0, benign=True)])
    assert r["score"] >= 70 and r["level"] in ("high", "critical")  # não foi limitado pelo teto de "benigno"


def test_non_voters_ignored():
    r = compute([P("VirusTotal", 60), P("GreyNoise", None), P("DNS", None)])
    assert r["score"] == 60


def test_level_thresholds():
    assert [level_for(s) for s in (0, 19, 20, 49, 50, 79, 80, 100)] == [
        "low", "low", "medium", "medium", "high", "high", "critical", "critical"]
