"""Score de risco próprio (0-100), com regra transparente.

1. Cada fonte devolve um risco de 0 a 100 (ou nenhum, se não opina).
2. Média ponderada pelos pesos abaixo (só entram fontes que opinaram).
3. Piso: o score nunca fica abaixo de 80% do maior risco individual, para que um
   sinal forte (ex.: 12 engines do VirusTotal) não seja diluído por fontes silenciosas.
   (Fontes ruidosas, como pulses da comunidade OTX, não contam para o piso.)
4. Teto: se uma fonte marca o IP como serviço legítimo conhecido (GreyNoise RIOT) e
   nenhuma outra passa de 50, o score é limitado a 15.
"""

WEIGHTS = {
    "VirusTotal": 0.50, "AbuseIPDB": 0.35, "GreyNoise": 0.15,
    "URLhaus": 0.40, "MalwareBazaar": 0.40, "ThreatFox": 0.40, "urlscan.io": 0.25, "OTX": 0.15,
}
DEFAULT_WEIGHT = 0.20
# Fontes de sinal ruidoso (contribuições da comunidade): entram na média, mas não puxam o piso nem impedem o teto.
NOISY = {"OTX"}

LEVELS = [(80, "critical"), (50, "high"), (20, "medium"), (0, "low")]

RECOMMENDATIONS = {
    "critical": "Tratar como malicioso confirmado: bloquear (firewall/proxy/EDR), buscar nos logs (SIEM/EDR) quais hosts se comunicaram com o IOC e abrir incidente.",
    "high": "Alta probabilidade de ser malicioso: bloquear preventivamente e buscar ocorrências nos logs dos últimos 30 dias.",
    "medium": "Suspeito: correlacionar com o contexto interno (host, usuário, horário, frequência), monitorar e bloquear se surgirem outros indícios.",
    "low": "Sem indícios relevantes nas fontes consultadas. Baixo risco não significa seguro: se o alerta persistir, investigue o comportamento do host.",
    "unknown": "Dados insuficientes. Configure as chaves de API, tente novamente ou consulte outras fontes.",
}


def level_for(score: int) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "low"


def compute(providers: list) -> dict:
    """providers: lista de dicts (ProviderResult.to_dict())."""
    voters = [p for p in providers if p.get("status") == "ok" and p.get("risk") is not None]
    if not voters:
        return {"score": None, "level": "unknown", "recommendation": RECOMMENDATIONS["unknown"], "breakdown": []}

    breakdown = [
        {"provider": p["provider"], "risk": int(p["risk"]), "weight": WEIGHTS.get(p["provider"], DEFAULT_WEIGHT)}
        for p in voters
    ]
    wsum = sum(b["weight"] for b in breakdown)
    avg = sum(b["risk"] * b["weight"] for b in breakdown) / wsum
    top = max((b["risk"] for b in breakdown if b["provider"] not in NOISY), default=0)
    score = max(avg, 0.8 * top)

    benign = any(p.get("benign") for p in providers)
    top_others = max((p["risk"] for p in voters if not p.get("benign") and p["provider"] not in NOISY), default=0)
    if benign and top_others < 50:
        score = min(score, 15)

    score = int(round(min(100, max(0, score))))
    level = level_for(score)
    return {"score": score, "level": level, "recommendation": RECOMMENDATIONS[level], "breakdown": breakdown}
