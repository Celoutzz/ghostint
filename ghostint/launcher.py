"""Ghostint: ponto de entrada de duplo clique (script ou .exe).

- Se o Ghostint já estiver rodando, só abre o navegador nele.
- Na primeira execução cria o .env ao lado do programa e o abre para você colocar as chaves.
- Procura uma porta livre, sobe o servidor local (127.0.0.1) e abre o navegador quando ele estiver pronto.
"""
import os
import shutil
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

import uvicorn

from app.config import BASE_DIR, settings
from app.main import app


def _bundled(name: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / name


def _is_ghostint(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/stats", timeout=1.5) as r:
            return r.status == 200 and b"total" in r.read(2000)
    except Exception:
        return False


def _port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def _first_run_env() -> bool:
    env = BASE_DIR / ".env"
    if env.exists():
        return False
    example = _bundled(".env.example")
    if example.exists():
        shutil.copyfile(example, env)
        return True
    return False


def main() -> None:
    host, port = settings.host, settings.port
    if _is_ghostint(port):
        print(f"Ghostint já está rodando em http://127.0.0.1:{port}, abrindo o navegador.")
        webbrowser.open(f"http://127.0.0.1:{port}")
        return
    for p in range(port, port + 20):
        if _port_free(host, p):
            port = p
            break
    else:
        print("Não encontrei uma porta livre entre 8000 e 8019.")
        time.sleep(5)
        return

    if _first_run_env():
        print(f"Primeira execução: criei o arquivo {BASE_DIR / '.env'}.")
        print("Coloque suas chaves de API nele (VT_API_KEY, ABUSEIPDB_API_KEY...), salve e reabra o Ghostint.")
        print("Sem chaves, ele já funciona com as fontes gratuitas.")
        try:
            if sys.platform == "win32":
                os.startfile(str(BASE_DIR / ".env"))  # type: ignore[attr-defined]
        except Exception:
            pass

    url = f"http://127.0.0.1:{port}"

    def open_when_ready():
        for _ in range(80):
            if _is_ghostint(port):
                webbrowser.open(url)
                return
            time.sleep(0.25)

    threading.Thread(target=open_when_ready, daemon=True).start()
    print(f"Ghostint em {url}  (feche esta janela para parar)")
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
