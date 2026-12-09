"""Formatação de datas no padrão brasileiro (Dia-Mês-Ano) e horário de Brasília (UTC-3)."""
from datetime import datetime, timedelta, timezone

BRT = timezone(timedelta(hours=-3))  # o Brasil não usa horário de verão desde 2019
MESES = ["janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto", "setembro", "outubro", "novembro", "dezembro"]


def br(iso: str, with_time: bool = True) -> str:
    """'2026-12-09' -> '09-12-2026'; '2026-12-09T19:15:00Z' -> '09-12-2026 16:15' (UTC-3)."""
    if not iso:
        return ""
    try:
        if len(iso) <= 10:
            d = datetime.fromisoformat(iso)
            return d.strftime("%d-%m-%Y")
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(BRT)
        return dt.strftime("%d-%m-%Y %H:%M") if with_time else dt.strftime("%d-%m-%Y")
    except ValueError:
        return iso


def br_now(now: datetime) -> str:
    return now.astimezone(BRT).strftime("%d-%m-%Y %H:%M") + " (horário de Brasília)"


def extenso(now: datetime) -> str:
    n = now.astimezone(BRT)
    return f"{n.day} de {MESES[n.month - 1]} de {n.year} às {n.hour}h{n.minute:02d}, horário de Brasília"


def data_extenso(iso: str) -> str:
    """'2026-03-05' ou '2026-03-05T22:10:00Z' -> '5 de março de 2026' (data em Brasília). Sem símbolos."""
    if not iso:
        return ""
    try:
        if len(iso) <= 10:
            d = datetime.fromisoformat(iso)
        else:
            dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
            d = (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(BRT)
        return f"{d.day} de {MESES[d.month - 1]} de {d.year}"
    except ValueError:
        return ""


def dias(n: int) -> str:
    return "menos de um dia" if n <= 0 else "1 dia" if n == 1 else f"{n} dias"
