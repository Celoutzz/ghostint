import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Path as PathParam, Query
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field

import httpx

from . import cves as cves_mod, db, enrich as enrich_mod, extract, feeds, reports
from .config import settings
from .ioc import parse_ioc
from .providers.urlscan import API as URLSCAN_API, UUID_RE, report_url, screenshot_url

log = logging.getLogger("ghostint")
STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    yield


# Sem /docs, /redoc nem /openapi.json: a UI não os usa e não há motivo para listar a API.
app = FastAPI(title="Ghostint", version="5.1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
# --- endurecimento: o Ghostint é local, então só aceita Host local (bloqueia DNS rebinding) e não deixa a UI ser
# embutida, indexada ou carregar nada fora da própria origem (exceto screenshots do urlscan.io).
_hosts = {"127.0.0.1", "localhost", "[::1]", "::1", settings.host}
_hosts |= {h.strip() for h in os.environ.get("GHOSTINT_ALLOWED_HOSTS", "").split(",") if h.strip()}
app.add_middleware(TrustedHostMiddleware, allowed_hosts=sorted(h for h in _hosts if h and h != "0.0.0.0"))

CSP = ("default-src 'self'; img-src 'self' https://urlscan.io data:; style-src 'self'; script-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@app.middleware("http")
async def csrf_guard(request, call_next):
    """Barra requisições que MUDAM algo (POST/DELETE) vindas de outra origem, inclusive de outra porta em localhost.

    Sem isso, uma página qualquer aberta no seu navegador poderia disparar consultas (gastando sua cota) ou
    pedir varreduras ao urlscan.io em seu nome. A UI do Ghostint sempre envia Origin igual ao Host.
    """
    if request.method not in _SAFE_METHODS:
        origin, site = request.headers.get("origin"), request.headers.get("sec-fetch-site")
        host = request.headers.get("host", "").lower()
        if (site and site not in ("same-origin", "none")) or (origin and urlparse(origin).netloc.lower() != host):
            return JSONResponse({"detail": "Origem não permitida."}, status_code=403)
    return await call_next(request)


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    h = resp.headers
    h["Content-Security-Policy"] = CSP
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api/"):
        h["Cache-Control"] = "no-store"
    return resp


app.mount("/static", StaticFiles(directory=STATIC), name="static")


class EnrichRequest(BaseModel):
    ioc: str = Field(min_length=1, max_length=2048)
    force: bool = False


class BulkRequest(BaseModel):
    iocs: list[str] = Field(min_length=1, max_length=50)
    force: bool = False


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(STATIC / "favicon.ico", media_type="image/x-icon")


@app.get("/api/capabilities")
def capabilities():
    return {"urlscan_submit": bool(settings.urlscan_key), "urlscan_visibility": settings.urlscan_visibility}


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


@app.post("/api/urlscan/submit")
async def urlscan_submit(req: ScanRequest):
    """Pede uma varredura NOVA ao urlscan.io. Só acontece por ação explícita do usuário: o site alvo recebe a visita."""
    if not settings.urlscan_key:
        raise HTTPException(400, "Defina URLSCAN_API_KEY no arquivo .env para solicitar varreduras.")
    try:
        ioc = parse_ioc(req.url)
    except ValueError as e:
        raise HTTPException(422, str(e))
    if ioc.type not in ("url", "domain"):
        raise HTTPException(422, "O urlscan.io só varre URLs e domínios.")
    target = ioc.value if ioc.type == "url" else f"http://{ioc.value}"
    async with httpx.AsyncClient(timeout=settings.timeout) as c:
        try:
            r = await c.post(f"{URLSCAN_API}/scan/", json={"url": target, "visibility": settings.urlscan_visibility},
                             headers={"API-Key": settings.urlscan_key, "Content-Type": "application/json"})
        except httpx.HTTPError:
            raise HTTPException(502, "Não consegui falar com o urlscan.io.")
    if r.status_code == 429:
        raise HTTPException(429, "Limite de varreduras do urlscan.io atingido. Tente mais tarde.")
    if r.status_code in (401, 403):
        raise HTTPException(502, "O urlscan.io recusou a chave de API.")
    if r.status_code >= 400:
        msg = ""
        try:
            msg = r.json().get("description") or r.json().get("message") or ""
        except Exception:
            pass
        raise HTTPException(422 if r.status_code == 400 else 502, f"urlscan.io: {msg or 'HTTP ' + str(r.status_code)}")
    uuid = r.json().get("uuid")
    if not (isinstance(uuid, str) and UUID_RE.match(uuid)):
        raise HTTPException(502, "Resposta inesperada do urlscan.io.")
    return {"uuid": uuid, "visibility": settings.urlscan_visibility, "report": report_url(uuid), "screenshot": screenshot_url(uuid)}


@app.get("/api/urlscan/scan/{uuid}")
async def urlscan_scan(uuid: str):
    """Consulta se a varredura pedida já terminou (leva de ~10 a 60 s)."""
    if not UUID_RE.match(uuid):
        raise HTTPException(422, "Identificador inválido.")
    headers = {"API-Key": settings.urlscan_key} if settings.urlscan_key else {}
    async with httpx.AsyncClient(timeout=settings.timeout) as c:
        try:
            r = await c.get(f"{URLSCAN_API}/result/{uuid}/", headers=headers)
        except httpx.HTTPError:
            raise HTTPException(502, "Não consegui falar com o urlscan.io.")
    if r.status_code == 404:
        return {"status": "pending"}
    if r.status_code == 410:
        return {"status": "deleted"}
    if r.status_code >= 400:
        raise HTTPException(502, f"urlscan.io respondeu HTTP {r.status_code}.")
    j = r.json()
    pg, ov = j.get("page") or {}, (j.get("verdicts") or {}).get("overall") or {}
    return {
        "status": "done", "screenshot": screenshot_url(uuid), "report": report_url(uuid),
        "page": {k: pg.get(k) for k in ("url", "ip", "country", "server", "status", "title")},
        "malicious": bool(ov.get("malicious")), "score": ov.get("score"),
        "categories": [str(c) for c in (ov.get("categories") or [])][:6],
    }


def _feed_client():
    return httpx.AsyncClient(timeout=settings.timeout, follow_redirects=True, headers={"User-Agent": "Ghostint/4.0 (feed reader)"})


@app.get("/api/news")
async def news(refresh: bool = False):
    """Últimas notícias de ataques cibernéticos (feeds públicos). Não envia nenhum dado de IOC."""
    if not settings.enable_feeds:
        raise HTTPException(404, "Feeds desativados (ENABLE_FEEDS=false no .env).")
    try:
        return await feeds.get_news(_feed_client, refresh)
    except Exception:
        log.exception("falha no feed de notícias")
        raise HTTPException(502, "Não consegui carregar os feeds agora.")


@app.get("/api/news/{item_id}/iocs")
async def news_iocs(item_id: str = PathParam(pattern=r"^[0-9a-f]{12}$")):
    """Lê o artigo (só dos veículos dos feeds) e lista os IOCs citados. Nada é consultado nas fontes de reputação."""
    if not settings.enable_feeds:
        raise HTTPException(404, "Feeds desativados (ENABLE_FEEDS=false no .env).")
    try:
        return await feeds.article_iocs(item_id)
    except KeyError as e:
        raise HTTPException(404, str(e.args[0]))
    except (httpx.HTTPError, ValueError) as e:
        raise HTTPException(502, f"Não consegui ler o artigo: {e}" if isinstance(e, ValueError) else "Não consegui falar com o veículo.")


class ExtractRequest(BaseModel):
    text: str = Field(min_length=1, max_length=extract.MAX_TEXT)


@app.post("/api/extract")
def extract_from_text(req: ExtractRequest):
    """Extrai IOCs de um texto colado. 100% local, não consulta nada."""
    return {"iocs": extract.extract_iocs(req.text)}


@app.get("/api/cves")
async def latest_cves(days: int = Query(7, ge=1, le=14)):
    if not settings.enable_feeds:
        raise HTTPException(404, "Feeds desativados (ENABLE_FEEDS=false no .env).")
    try:
        return await cves_mod.get_cves(_feed_client, days)
    except (httpx.HTTPError, ValueError) as e:
        raise HTTPException(502, f"NVD: {e}" if isinstance(e, ValueError) else "Não consegui falar com o NVD.")


@app.get("/api/providers")
def providers():
    return [
        {
            "name": p.name,
            "supports": list(p.supports),
            "needs_key": p.needs_key,
            "configured": p.configured(),
            "enabled": p.enabled(),
            "hint": p.key_hint,
            "sections": list(p.sections),
            "env_var": p.env_var or None,   # só o NOME da variável; o valor da chave nunca sai do servidor
            "signup": p.signup or None,
            "note": p.note or None,
        }
        for p in enrich_mod.PROVIDERS
    ]


@app.post("/api/enrich")
async def enrich_one(req: EnrichRequest):
    try:
        return await enrich_mod.enrich(req.ioc, req.force)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@app.post("/api/bulk")
async def enrich_bulk(req: BulkRequest):
    sem = asyncio.Semaphore(2)  # respeita limites das APIs gratuitas
    unique = list(dict.fromkeys(s.strip() for s in req.iocs if s.strip()))

    async def one(raw: str):
        async with sem:
            try:
                return {"input": raw, "ok": True, "result": await enrich_mod.enrich(raw, req.force)}
            except ValueError as e:
                return {"input": raw, "ok": False, "error": str(e)}
            except Exception:
                log.exception("erro inesperado ao enriquecer %s", raw)
                return {"input": raw, "ok": False, "error": "Erro inesperado ao consultar este IOC."}

    return await asyncio.gather(*(one(r) for r in unique))


@app.get("/api/history")
def history(
    q: str = "",
    type: str = "",
    level: str = "",
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    return db.history(q=q.strip(), ioc_type=type, level=level, limit=limit, offset=offset)


@app.get("/api/history.csv")
def history_csv():
    rows = db.history(limit=100000)
    return Response(
        reports.history_csv(rows),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="ghostint-historico.csv"'},
    )


@app.get("/api/history/{lookup_id}")
def history_item(lookup_id: int):
    r = db.get(lookup_id)
    if not r:
        raise HTTPException(404, "Consulta não encontrada.")
    return r


@app.get("/api/history/{lookup_id}/export")
def export_item(lookup_id: int, format: str = Query("md", pattern="^(md|json)$")):
    r = db.get(lookup_id)
    if not r:
        raise HTTPException(404, "Consulta não encontrada.")
    if format == "json":
        body, mime = json.dumps(r, ensure_ascii=False, indent=2), "application/json; charset=utf-8"
    else:
        body, mime = reports.to_markdown(r), "text/markdown; charset=utf-8"
    return Response(body, media_type=mime, headers={"Content-Disposition": f'attachment; filename="ghostint-{lookup_id}.{format}"'})


@app.delete("/api/history/{lookup_id}")
def delete_item(lookup_id: int):
    if not db.delete(lookup_id):
        raise HTTPException(404, "Consulta não encontrada.")
    return {"deleted": lookup_id}


@app.get("/api/stats")
def stats():
    return db.stats()
