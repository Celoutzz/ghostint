@echo off
REM Inicia o Ghostint no Windows (duplo clique).
cd /d "%~dp0"
if not exist .venv (
  echo Criando ambiente virtual...
  python -m venv .venv || (echo Python nao encontrado. Instale em python.org & pause & exit /b 1)
)
call .venv\Scripts\activate.bat
pip install -q -r requirements.txt
if not exist .env copy .env.example .env >nul
echo.
echo  Abrindo http://127.0.0.1:8000  (feche esta janela para parar o servidor)
echo.
start "" http://127.0.0.1:8000
python -m app
pause
