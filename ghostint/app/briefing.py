"""Briefing investigativo do Ghostint.

Regras fundamentais (valem para todo o módulo):
1. FATO = algo que uma fonte retornou. Sempre tem origem (fonte) e, quando a fonte informou, data.
2. HIPÓTESE = inferência do próprio Ghostint a partir de fatos/regras locais. Sempre rotulada como tal,
   com a base (de onde veio) e um nível de confiança. Nunca é apresentada como fato.
3. Nunca inventar histórico. Sem dado de uma fonte, o tópico diz "sem vestígios" e lista quem foi consultado.
4. "Sem registro" numa fonte não é prova de inocência; fontes sem chave ou com erro aparecem como indisponíveis.
5. Cada tipo de IOC (ip, domínio, URL, hash) recebe regras e próximos passos específicos.
"""
from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import quote, urlparse

from .fmt import br, br_now, data_extenso, dias

VERSION = 3

# Ordem de leitura para o analista: conclusão, histórico, depois as evidências que sustentam a conclusão.
DISPLAY_ORDER = ["history", "discovery", "infrastructure", "threat"]
ASSESS_TITLE = "Ghostint Intelligence Assessment"

SECTION_META = [
    ("discovery", "Initial Discovery",
     "O que as fontes encontraram de imediato sobre este indicador."),
    ("infrastructure", "Infrastructure Correlation",
     "Infraestrutura relacionada: ASN, DNS, certificados, registro e hospedagem."),
    ("history", "Historical Behavior",
     "Histórico de atividade e comportamento conhecido, em ordem cronológica."),
    ("threat", "Threat & Campaign Correlation",
     "Associações documentadas com malware, campanhas e grupos de ameaça (dado de terceiros)."),
]

EMPTY_TEXT = {
    "discovery": "nenhum achado sobre este IOC",
    "infrastructure": "nenhum dado de infraestrutura (ASN, DNS, certificados, registro)",
    "history": "nenhum histórico de atividade",
    "threat": "nenhuma associação documentada com malware, campanha ou grupo de ameaça",
}

LEVEL_PT = {"critical": "crítico", "high": "alto", "medium": "médio", "low": "baixo", "unknown": "sem dados"}
RISKY_EXT = (".exe", ".dll", ".scr", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".hta", ".lnk",
             ".iso", ".img", ".zip", ".rar", ".7z", ".jar", ".apk", ".docm", ".xlsm")
HOSTING_HINTS = ("data center", "web hosting", "transit", "content delivery", "vpn", "cdn")


# ----------------------------------------------------------------------------- utilidades
def _parse(d: str):
    try:
        dt = datetime.fromisoformat(d.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, AttributeError):
        return None


def _days_since(d: str, now: datetime):
    dt = _parse(d) if d else None
    return None if dt is None else (now - dt).days


def _cut(s: str, n: int = 150) -> str:
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def _kq(s: str) -> str:
    """Escapa para string KQL/Falcon entre aspas."""
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


# ----------------------------------------------------------------------------- hipóteses
# Textos curtos, uma frase, sem parênteses, dois pontos, ponto e vírgula ou travessões:
# assim podem ser copiados direto para o ticket.
def _rules(ctx: dict) -> list:
    H = []

    def add(section, text, basis, conf):
        H.append({"section": section, "text": text, "basis": basis, "confidence": conf})

    t, d, now = ctx["type"], ctx["d"], ctx["now"]
    mal_src, clean_src = ctx["mal_src"], ctx["clean_src"]
    vt, ab, gn = d.get("VirusTotal", {}), d.get("AbuseIPDB", {}), d.get("GreyNoise", {})
    uscan = d.get("urlscan.io", {})

    # --- convergência entre fontes
    if len(mal_src) >= 2:
        nomes = " e ".join([", ".join(mal_src[:-1]), mal_src[-1]]) if len(mal_src) > 2 else " e ".join(mal_src)
        add("discovery", f"{len(mal_src)} fontes independentes, {nomes}, classificam o IOC como malicioso, "
                         "o que reduz a chance de falso positivo.", mal_src, "alta")
    elif len(mal_src) == 1 and clean_src:
        add("discovery", f"Só {mal_src[0]} sinaliza o IOC e {', '.join(clean_src)} não confirma, então valide em uma segunda fonte "
                         "antes de bloquear.", mal_src + clean_src, "média")

    # --- IP
    if t == "ip":
        if gn.get("noise") and not gn.get("riot"):
            add("discovery", "O IP varre a internet em massa, o que sugere atividade automatizada e não um ataque direcionado.",
                ["GreyNoise"] + (["AbuseIPDB"] if ab.get("reports") else []), "média")
        if gn.get("riot"):
            add("discovery", f"O IP pertence a {gn.get('name') or 'um serviço legítimo conhecido'}, então o alerta tende a ser "
                             "tráfego legítimo, mas confirme porta e volume.", ["GreyNoise"], "média")
        ut = (ab.get("usage_type") or "").lower()
        if ut and any(h in ut for h in HOSTING_HINTS):
            add("infrastructure", "O IP é de infraestrutura compartilhada, então a reputação pode refletir outro cliente do mesmo provedor.",
                ["AbuseIPDB"], "média")
        if ab.get("is_tor"):
            add("infrastructure", "O IP é nó de saída Tor, então a origem real do ator não é identificável.", ["AbuseIPDB"], "alta")

    # --- domínio / URL
    if t in ("domain", "url"):
        age = _days_since(vt.get("creation"), now) if vt.get("creation") else None
        flagged = bool(mal_src) or (vt.get("sus") or 0) > 0
        if age is not None and age <= 30:
            if flagged:
                add("infrastructure", f"Domínio registrado há {dias(age)} e já com sinais de maldade, perfil compatível com "
                                      "infraestrutura descartável.", ["VirusTotal"] + mal_src, "média")
            else:
                add("infrastructure", f"Domínio com apenas {dias(age)} e sem detecções, então a falta de detecção vale pouco.",
                    ["VirusTotal"], "baixa")
        if uscan.get("brands") and (uscan.get("malicious") or mal_src):
            add("threat", f"O urlscan.io viu referência às marcas {', '.join(uscan['brands'][:3])} numa página suspeita, "
                          "o que pode indicar phishing que imita a marca.", ["urlscan.io"] + mal_src, "baixa")

    if t == "url":
        u = urlparse(ctx["ioc"])
        try:
            ip_address(u.hostname or "")
            add("infrastructure", "A URL aponta direto para um IP, padrão comum em entrega de payload e phishing simples.",
                ["análise local da URL"], "baixa")
        except ValueError:
            pass
        if u.path.lower().endswith(RISKY_EXT):
            add("discovery", f"O caminho termina em {u.path.lower().rsplit('.', 1)[-1]}, o que indica arquivo executável ou compactado, "
                             "então investigue o hash se houve download.", ["análise local da URL"], "baixa")

    # --- hash
    if t == "hash":
        age = _days_since(vt.get("first_submission"), now) if vt.get("first_submission") else None
        if age is not None and age <= 7 and (vt.get("mal") or 0) <= 5:
            add("history", f"Amostra vista há {dias(age)} e com poucas detecções, e amostras novas costumam estar à frente das assinaturas.",
                ["VirusTotal"], "média")

    # --- atividade recente x dormente
    acts = [(dd["activity"], prov) for prov, dd in d.items() if dd.get("activity")]
    if acts and (mal_src or ctx["level"] in ("high", "critical", "medium")):
        latest = max(a for a, _ in acts)
        age = _days_since(latest, now)
        basis = sorted({p for a, p in acts if a == latest})
        if age is not None and age <= 7:
            add("history", f"Última atividade em {data_extenso(latest)}, há {dias(age)}, o que sugere indicador ainda em uso.", basis, "média")
        elif age is not None and age > 180:
            add("history", f"Última atividade em {data_extenso(latest)}, há {dias(age)}, e o indicador pode estar inativo ou reaproveitado.",
                basis, "baixa")

    # --- ressalva de atribuição
    names, srcs = [], []
    for prov, key in (("OTX", "adversaries"), ("OTX", "families"), ("ThreatFox", "malware")):
        v = d.get(prov, {}).get(key)
        if v:
            names += v if isinstance(v, list) else [v]
            srcs.append(prov)
    for prov, key in (("MalwareBazaar", "signature"), ("VirusTotal", "threat_label")):
        v = d.get(prov, {}).get(key)
        if v:
            names.append(v)
            srcs.append(prov)
    names = list(dict.fromkeys(str(n) for n in names if n))
    if names:
        add("threat", f"A ligação com {', '.join(names[:4])} é dado de terceiros e continua sendo hipótese até ser confirmada "
                      "no seu ambiente.", sorted(set(srcs)), "baixa")
    return H


# ----------------------------------------------------------------------------- próximos passos
def _hunt_queries(ioc, kind: str) -> list:
    v = _kq(ioc.value)
    if kind == "ip":
        q = [
            ("Sentinel/Defender: conexões de rede", "KQL",
             f'DeviceNetworkEvents\n| where Timestamp > ago(30d)\n| where RemoteIP == "{v}"\n'
             f'| summarize Eventos=count(), Primeiro=min(Timestamp), Ultimo=max(Timestamp) by DeviceName, InitiatingProcessFileName, RemotePort\n'
             f'| order by Eventos desc'),
            ("Sentinel: firewall/proxy (CEF)", "KQL",
             f'CommonSecurityLog\n| where TimeGenerated > ago(30d)\n| where DestinationIP == "{v}" or SourceIP == "{v}"\n'
             f'| summarize Eventos=count(), Primeiro=min(TimeGenerated), Ultimo=max(TimeGenerated) by DeviceVendor, DeviceAction, SourceIP, DestinationIP, DestinationPort'),
            ("Sentinel: logins vindos do IP", "KQL",
             f'SigninLogs\n| where TimeGenerated > ago(30d)\n| where IPAddress == "{v}"\n'
             f'| summarize Tentativas=count(), Sucessos=countif(ResultType == "0") by UserPrincipalName, AppDisplayName'),
            ("CrowdStrike Falcon (Event Search)", "Falcon",
             f'event_simpleName={"NetworkConnectIP6" if ioc.subtype == "ipv6" else "NetworkConnectIP4"} '
             f'{"RemoteAddressIP6" if ioc.subtype == "ipv6" else "RemoteAddressIP4"}="{v}"\n| stats count by ComputerName, RemotePort'),
        ]
    elif kind == "domain":
        q = [
            ("Sentinel: consultas DNS", "KQL",
             f'DnsEvents\n| where TimeGenerated > ago(30d)\n| where Name =~ "{v}" or Name endswith ".{v}"\n'
             f'| summarize Consultas=count(), Primeiro=min(TimeGenerated), Ultimo=max(TimeGenerated) by ClientIP, Name'),
            ("Sentinel/Defender: conexões a URLs do domínio", "KQL",
             f'DeviceNetworkEvents\n| where Timestamp > ago(30d)\n| where RemoteUrl has "{v}"\n'
             f'| summarize Eventos=count(), Primeiro=min(Timestamp), Ultimo=max(Timestamp) by DeviceName, InitiatingProcessFileName, RemoteUrl'),
            ("CrowdStrike Falcon (Event Search)", "Falcon",
             f'event_simpleName=DnsRequest DomainName="*{v}"\n| stats count by ComputerName, DomainName'),
        ]
    elif kind == "url":
        host = _kq(ioc.host or "")
        q = [
            ("Sentinel/Defender: acesso à URL/host", "KQL",
             f'DeviceNetworkEvents\n| where Timestamp > ago(30d)\n| where RemoteUrl has "{host}"\n'
             f'| summarize Eventos=count(), Primeiro=min(Timestamp), Ultimo=max(Timestamp) by DeviceName, InitiatingProcessFileName, RemoteUrl'),
            ("Defender for Office 365: URL em e-mails (se você ingere)", "KQL",
             f'EmailUrlInfo\n| where Timestamp > ago(30d)\n| where Url == "{v}" or UrlDomain =~ "{host}"\n'
             f'| project Timestamp, NetworkMessageId, Url, UrlDomain'),
            ("CrowdStrike Falcon (Event Search)", "Falcon",
             f'event_simpleName=DnsRequest DomainName="{host}"\n| stats count by ComputerName, DomainName'),
        ]
    else:  # hash
        col = {"md5": "MD5", "sha1": "SHA1"}.get(ioc.subtype, "SHA256")
        q = [
            ("Sentinel/Defender: arquivos", "KQL",
             f'DeviceFileEvents\n| where Timestamp > ago(30d)\n| where {col} == "{v}"\n'
             f'| summarize Eventos=count(), Primeiro=min(Timestamp), Ultimo=max(Timestamp) by DeviceName, FileName, FolderPath, ActionType'),
            ("Sentinel/Defender: execuções", "KQL",
             f'DeviceProcessEvents\n| where Timestamp > ago(30d)\n| where {col} == "{v}"\n'
             f'| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName'),
        ]
        if ioc.subtype in ("md5", "sha256"):
            q.append(("CrowdStrike Falcon (Event Search)", "Falcon",
                      f'event_simpleName=ProcessRollup2 {"MD5HashData" if ioc.subtype == "md5" else "SHA256HashData"}="{v}"\n'
                      f'| stats count by ComputerName, FileName, CommandLine'))
    return [{"label": a, "language": b, "text": c} for a, b, c in q]


def _next_steps(ioc, ctx: dict, score: dict, results: list) -> list:
    t, level, now = ioc.type, score["level"], ctx["now"]
    hot = level in ("critical", "high")
    steps = []

    def add(title, detail, priority, links=None, queries=None, kind="investigar"):
        steps.append({"title": title, "detail": detail, "priority": priority, "kind": kind,
                      "links": links or [], "queries": queries or []})

    hunt_pri = "alta" if hot else ("média" if level == "medium" else "baixa")
    add("Procurar o IOC nos seus logs (últimos 30 dias)",
        "Descubra quais hosts, usuários ou contas interagiram com o indicador e quando foi a primeira e a última vez. "
        "Adapte os nomes de tabela ao que você ingere.", hunt_pri, queries=_hunt_queries(ioc, t), kind="caçar")

    if hot:
        add("Conter após validar o contexto",
            "Bloqueie o IOC (firewall/proxy/DNS e gestão de IOC do EDR) e isole os hosts que apareceram na busca acima. "
            "Registre quem aprovou e quando.", "alta", kind="conter")

    ip = ioc.value
    if t == "ip":
        add("Pivotar pela infraestrutura do IP",
            "Veja portas/serviços expostos e outros nomes hospedados no mesmo endereço.", "média" if hot else "baixa",
            links=[{"label": "Shodan", "url": f"https://www.shodan.io/host/{ip}"},
                   {"label": "Censys", "url": f"https://search.censys.io/hosts/{ip}"},
                   {"label": "Talos", "url": f"https://talosintelligence.com/reputation_center/lookup?search={quote(ip)}"}])
    elif t == "domain":
        links = [{"label": "crt.sh (certificados emitidos)", "url": f"https://crt.sh/?q={quote(ioc.value)}"},
                 {"label": "Talos", "url": f"https://talosintelligence.com/reputation_center/lookup?search={quote(ioc.value)}"}]
        add("Pivotar por certificados e infraestrutura", "Certificados emitidos para o domínio revelam subdomínios e domínios irmãos "
            "da mesma campanha.", "média" if hot else "baixa", links=links)
    elif t == "url":
        h = ioc.host or ""
        links = [{"label": "Buscar no urlscan.io", "url": f"https://urlscan.io/search/#{quote('domain:' + h, safe='')}"}]
        shot = any((r.extras or {}).get("screenshots") for r in results)
        add("Revisar a página sem abri-la no seu navegador",
            "Use o screenshot e o relatório do urlscan abaixo (ou peça uma nova varredura pelo botão)."
            if shot else "Não há varredura pública. Peça uma nova pelo botão do urlscan (se configurado) em vez de abrir a URL na sua máquina.",
            "alta" if hot else "média", links=links)
    else:
        links = [{"label": "Hybrid Analysis", "url": f"https://www.hybrid-analysis.com/search?query={quote(ioc.value)}"},
                 {"label": "VirusTotal: aba Behavior", "url": f"https://www.virustotal.com/gui/file/{ioc.value}/behavior"}]
        add("Entender o comportamento do arquivo",
            "Se o arquivo estiver disponível, detone-o em sandbox. No EDR, olhe a árvore de processos, a linha de comando e o processo pai "
            "da execução.", "alta" if hot else "média", links=links)

    if any((r.extras or {}).get("resolved") for r in results):
        add("Investigar os IPs associados", "Use os botões de pivot na seção de infraestrutura para consultar cada IP resolvido.",
            "média" if hot else "baixa", kind="investigar")
    if any((r.extras or {}).get("mitre") for r in results):
        add("Mapear as técnicas MITRE nas suas detecções",
            "Verifique se existem regras de detecção para as técnicas listadas e use-as para procurar atividade correlata no host.",
            "média", kind="detecção")
    if ctx["hyps_by_text"].get("single"):
        add("Validar a detecção isolada", "Apenas uma fonte sinaliza o IOC. Confirme manualmente em outra fonte antes de bloquear.",
            "alta", kind="validar")

    unavailable = [r for r in results if r.status in ("no_key", "error")]
    if unavailable:
        add("Melhorar a cobertura das fontes",
            "Fontes indisponíveis nesta consulta: " + "; ".join(f"{r.provider} ({r.error})" for r in unavailable) + ".", "baixa",
            kind="configurar")

    if level in ("low", "unknown"):
        add("Encerrar só com justificativa registrada",
            "Se o contexto do alerta (usuário, host, horário, volume) for consistente com atividade legítima, registre a justificativa e as "
            "fontes consultadas. Se o indicador for recente, reconsulte em 24 a 48 horas.", "média", kind="documentar")
    add("Anexar o briefing ao ticket",
        "Exporte o relatório (.md): ele leva fatos com fonte e data, hipóteses rotuladas e o resumo executivo.", "baixa", kind="documentar")

    order = {"alta": 0, "média": 1, "baixa": 2}
    steps.sort(key=lambda s: order[s["priority"]])
    return steps




# ----------------------------------------------------------------------------- montagem
def _rank_key_facts(by_section: dict, rank: dict, per_source: int = 1, limit: int = 4) -> None:
    """Marca como `key` o primeiro fato de cada fonte (fontes mais graves primeiro, até `limit`) e põe os principais no topo.

    Nada é descartado: os demais fatos ficam na lista, para a tela mostrá-los em 'mais evidências'.
    """
    for key, facts in by_section.items():
        order = sorted(range(len(facts)), key=lambda i: (rank.get(facts[i]["source"], 9), i))
        taken, count = set(), {}
        for i in order:
            src = facts[i]["source"]
            if count.get(src, 0) < per_source and len(taken) < limit:
                taken.add(i)
                count[src] = count.get(src, 0) + 1
        for i, f in enumerate(facts):
            f["key"] = i in taken
        main = sorted((f for f in facts if f["key"]), key=lambda f: (rank.get(f["source"], 9),))
        if key == "history":
            main.sort(key=lambda f: (f.get("date") is None, f.get("date") or ""))
        rest = [f for f in facts if not f["key"]]
        by_section[key] = main + rest


def _fact_line(f: dict, with_link: bool = False) -> str:
    d = f"{f['source']}, {br(f['date'])}" if f.get("date") else f"{f['source']}, sem data na fonte"
    return f"{f['text']} [{d}]"


def _summary(ioc_text: str, ioc, now, ok, score, conf, key_facts, nh, extra_limits, safe_text) -> list:
    names = ", ".join(r.provider for r in ok) or "nenhuma fonte com dados"
    paras = [f"O IOC {ioc_text} ({ioc.type}) foi consultado em {br_now(now)}. Fontes com dados: {names}."]
    paras.append("Risco calculado: " + ("sem dados suficientes" if score["score"] is None else f"{score['score']}/100 ({LEVEL_PT[score['level']]})")
                 + f", confiança {conf}.")
    if key_facts:
        paras.append("Fatos principais, cada um com fonte e data:")
        paras += ["• " + safe_text(_fact_line(f)) for f in key_facts]
    else:
        paras.append("Nenhuma fonte consultada retornou registros sobre este IOC. Não há vestígios a reportar.")
    if nh:
        paras.append(f"Hipóteses, não confirmadas: {nh}, rotuladas nos tópicos com base e confiança.")
    if extra_limits:
        paras.append("Limitações: " + " ".join(_cut(x, 120) for x in extra_limits[:3]))
    return paras


def _topics_text(sections: list, assessment: dict) -> str:
    """Tópicos em texto simples, na ordem de leitura (conclusão, histórico, evidências), prontos para copiar."""
    a = assessment
    score = "sem dados" if a["score"] is None else f"{a['score']}/100 ({LEVEL_PT[a['level']]})"
    out = [f"1. {ASSESS_TITLE}", f"• Reputação do indicador: {score}.", f"• Confiança da avaliação: {a['confidence']}.",
           f"• {a['recommendation']}"]
    if a["historical"]["relevant"]:
        out += ["• Sinais históricos: " + " ".join(x["text"] for x in a["historical"]["items"][:3])]
    out.append("")
    by = {s_["key"]: s_ for s_ in sections}
    for i, key in enumerate(DISPLAY_ORDER, 2):
        sec = by[key]
        out.append(f"{i}. {sec['title']}")
        keyf = [f for f in sec["facts"] if f.get("key")]
        if keyf:
            out += ["• " + _fact_line(f) for f in keyf]
        elif sec["empty_note"]:
            out.append("• " + sec["empty_note"])
        out += [f"• Hipótese, confiança {h['confidence']}: {h['text']}" for h in sec["hypotheses"]]
        out.append("")
    return "\n".join(out).rstrip()


def _historical_signals(ok: list, d: dict) -> dict:
    """Sinais históricos: registros passados que existem independentemente da reputação atual."""
    items = []

    def add(src, text, date=None):
        items.append({k: v for k, v in {"source": src, "text": text, "date": date}.items() if v})

    for p in ("URLhaus", "ThreatFox", "MalwareBazaar"):
        x = d.get(p, {})
        if x.get("listed"):
            add(p, f"Registrado no {p}, base de malware e infraestrutura maliciosa.", x.get("activity"))
    otx = d.get("OTX", {})
    if otx.get("pulses"):
        add("OTX", f"Citado em {otx['pulses']} pulse(s) da comunidade.", otx.get("latest"))
    ab = d.get("AbuseIPDB", {})
    if ab.get("reports"):
        add("AbuseIPDB", f"{ab['reports']} relatório(s) de abuso nos últimos 90 dias.", ab.get("activity"))
    vt = d.get("VirusTotal", {})
    if (vt.get("mal") or 0) + (vt.get("sus") or 0) > 0:
        add("VirusTotal", f"{(vt.get('mal') or 0)} engine(s) maliciosa(s) e {(vt.get('sus') or 0)} suspeita(s) na análise mais recente.", vt.get("activity"))
    us = d.get("urlscan.io", {})
    if us.get("malicious"):
        add("urlscan.io", "Varredura anterior classificada como maliciosa.", us.get("activity"))
    strong = [x for x in items if x["source"] in ("URLhaus", "ThreatFox", "MalwareBazaar")]
    return {"items": items, "relevant": bool(strong) or len(items) >= 2}


def _confidence(used, ok, score, mal_src, clean_src, has_dates):
    """Confiança da avaliação (não é reputação): quanta base sustenta a conclusão. Critérios abertos, 0 a 5 pontos."""
    n_op = len(score["breakdown"])
    if n_op == 0:
        return "sem dados", [{"text": "Nenhuma fonte emitiu opinião de risco.", "ok": False}]
    answered = [r for r in used if r.status in ("ok", "not_found")]
    coverage = len(answered) / len(used) if used else 0
    conflict = bool(mal_src) and bool(clean_src)
    pts, factors = 0, []

    def crit(ok_, yes, no, w=1):
        nonlocal pts
        pts += w if ok_ else 0
        factors.append({"text": yes if ok_ else no, "ok": bool(ok_)})

    pts += 2 if n_op >= 3 else 1 if n_op == 2 else 0
    factors.append({"text": f"{n_op} fonte(s) com opinião de risco.", "ok": n_op >= 2})
    crit(coverage >= 0.8, f"{len(answered)} de {len(used)} fontes aplicáveis responderam.", f"Só {len(answered)} de {len(used)} fontes aplicáveis responderam.")
    crit(not conflict, "Sem divergência entre fontes.", "Há divergência: uma fonte marca como malicioso e outra como limpo.")
    crit(has_dates, "Há evidências com data informada pela fonte.", "Nenhuma evidência traz data.")
    level = "alta" if pts >= 4 else "média" if pts >= 2 else "baixa"
    return level, factors


def build(ioc, results: list, score: dict, defanged: str, now: datetime = None) -> dict:
    now = now or datetime.now(timezone.utc)
    used = [r for r in results if r.status != "skipped"]
    ok = [r for r in used if r.status == "ok"]

    by_section = {k: [] for k, _, _ in SECTION_META}
    for r in ok:
        for f in r.facts:
            by_section[f["section"]].append({k: v for k, v in f.items() if k != "section"})
    for k in ("history",):  # histórico em ordem cronológica; sem data vai para o fim
        by_section[k].sort(key=lambda f: (f.get("date") is None, f.get("date") or ""))
    rank = {r.provider: {"malicious": 0, "suspicious": 1}.get(r.verdict, 2) for r in ok}
    _rank_key_facts(by_section, rank)

    mal_src = [r.provider for r in ok if r.verdict == "malicious"]
    clean_src = [r.provider for r in ok if r.verdict in ("clean", "benign")]
    ctx = {
        "type": ioc.type, "ioc": ioc.value, "now": now, "level": score["level"],
        "d": {r.provider: r.data for r in ok}, "mal_src": mal_src, "clean_src": clean_src, "facts": by_section,
        "hyps_by_text": {"single": len(mal_src) == 1 and bool(clean_src)},
    }
    hyps = _rules(ctx)

    sections = []
    for key, title, subtitle in SECTION_META:
        cov = {"with_data": [], "no_record": [], "unavailable": []}
        for r in used:
            if key not in (r.sections or []):
                continue
            if r.status in ("no_key", "error"):
                cov["unavailable"].append({"name": r.provider, "reason": r.error or r.status})
            elif r.status == "ok" and any(f["section"] == key for f in r.facts):
                cov["with_data"].append(r.provider)
            else:
                cov["no_record"].append(r.provider)
        facts = by_section[key]
        note = None
        if not facts:
            consulted = ", ".join(cov["no_record"]) or None
            note = (f"Sem vestígios: {consulted} foram consultadas e não retornaram {EMPTY_TEXT[key]} para este IOC."
                    if consulted else f"Nenhuma fonte disponível cobre este tópico para o tipo {ioc.type}.")
            if cov["unavailable"]:
                note += " Não foi possível consultar: " + ", ".join(u["name"] for u in cov["unavailable"]) + "."
            note += " Isso não prova que o IOC seja benigno."
        sections.append({"key": key, "title": title, "subtitle": subtitle, "facts": facts, "coverage": cov, "empty_note": note,
                         "hypotheses": [{k: v for k, v in h.items() if k != "section"} for h in hyps if h["section"] == key]})

    # --- avaliação do analista: reputação do indicador x confiança da avaliação x sinais históricos
    n_op = len(score["breakdown"])
    limits = [f"{r.provider}: {r.error}" for r in used if r.status in ("no_key", "error")]
    if score["score"] is None:
        limits.append("Nenhuma fonte emitiu opinião de risco, então não há base para classificar o IOC.")
    if score["level"] in ("low", "unknown"):
        limits.append("Ausência de detecção não prova que o IOC seja benigno, pois indicadores novos ou direcionados podem ainda não ter reputação.")
    limits.append(f"Os dados refletem o momento da consulta, {br_now(now)}, e reputações mudam com o tempo.")
    historical = _historical_signals(ok, ctx["d"])
    has_dates = any(f.get("date") for fs in by_section.values() for f in fs)
    conf, conf_factors = _confidence(used, ok, score, mal_src, clean_src, has_dates)
    if score["level"] in ("low", "unknown") and historical["relevant"]:
        hyps.append({"section": "history", "text": "A reputação atual é baixa, mas há registros históricos relevantes, então revise antes de encerrar o alerta.",
                     "basis": sorted({x["source"] for x in historical["items"]}), "confidence": "média"})
        sec_h = next(s_ for s_ in sections if s_["key"] == "history")
        sec_h["hypotheses"].append({k: v for k, v in hyps[-1].items() if k != "section"})
    assessment = {"title": ASSESS_TITLE, "score": score["score"], "level": score["level"], "recommendation": score["recommendation"],
                  "breakdown": score["breakdown"], "confidence": conf, "confidence_factors": conf_factors,
                  "confidence_basis": f"{n_op} fonte(s) emitiram opinião de risco.", "limitations": limits,
                  "reputation": {"score": score["score"], "level": score["level"]}, "historical": historical}

    # --- linha do tempo
    seen, timeline = set(), []
    for key, _, _ in SECTION_META:
        for f in by_section[key]:
            if f.get("date") and (f["date"], f["text"], f["source"]) not in seen:
                seen.add((f["date"], f["text"], f["source"]))
                timeline.append({"date": f["date"], "text": _cut(f["text"]), "source": f["source"], "section": key})
    timeline.sort(key=lambda e: e["date"])

    # --- resumo executivo (determinístico: só fatos citados e hipóteses contadas)
    key_facts = ([f for f in by_section["discovery"] if f.get("key")][:3] + [f for f in by_section["threat"] if f.get("key")][:1])[:4]
    nh = len(hyps)
    extra_limits = [x for x in limits if not x.startswith("Os dados refletem")]
    # Na tela o IOC aparece em texto puro (sem link). Na cópia/exportação ele é "defanged".
    plain = _summary(ioc.value, ioc, now, ok, score, conf, key_facts, nh, extra_limits, lambda t: t)
    safe = _summary(defanged, ioc, now, ok, score, conf, key_facts, nh, extra_limits, lambda t: t.replace(ioc.value, defanged))

    steps = _next_steps(ioc, ctx, score, used)
    return {"version": VERSION, "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "executive_summary": plain,
            "executive_summary_safe": safe, "topics_text": _topics_text(sections, assessment).replace(ioc.value, defanged),
            "sections": sections, "assessment": assessment, "next_steps": steps, "timeline": timeline,
            "counts": {"facts": sum(len(s["facts"]) for s in sections), "hypotheses": nh}}
