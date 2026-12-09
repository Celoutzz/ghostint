#!/usr/bin/env bash
# Inicia o Ghostint no Linux/macOS.
set -e
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
source .venv/bin/activate
pip install -q -r requirements.txt
[ -f .env ] || cp .env.example .env
echo "Ghostint em http://127.0.0.1:8000 (Ctrl+C para parar)"
python -m app
