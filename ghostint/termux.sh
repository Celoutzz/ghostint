#!/data/data/com.termux/files/usr/bin/bash
# Ghostint no Android (Termux). Roda 100% no celular, só em 127.0.0.1.
# Instale o Termux pelo F-Droid (a versão da Play Store está desatualizada).
# Uso: bash termux.sh
set -e
cd "$(dirname "$0")"

if [ ! -f .ghostint-installed ]; then
  echo ">> Instalando dependências (só na primeira vez)..."
  pkg update -y
  # pydantic precisa de Rust para compilar; no Termux usamos o pacote pronto.
  pkg install -y python python-pydantic termux-api
  # uvicorn simples (sem [standard]: uvloop/httptools costumam falhar no Termux)
  pip install fastapi "uvicorn>=0.29" "httpx>=0.27" "python-dotenv>=1.0" "defusedxml>=0.7"
  touch .ghostint-installed
fi

[ -f .env ] || cp .env.example .env
command -v termux-wake-lock >/dev/null && termux-wake-lock || true

URL="http://127.0.0.1:8000"
( sleep 4; termux-open-url "$URL" 2>/dev/null || true ) &
echo ">> Ghostint em $URL (abra no navegador do celular). Ctrl+C para parar."
python -m app
