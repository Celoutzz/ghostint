@echo off
REM Gera dist\Ghostint.exe (precisa de Python instalado so para construir).
cd /d "%~dp0"
python -m venv .venv-build || (echo Python nao encontrado & pause & exit /b 1)
call .venv-build\Scripts\activate.bat
pip install -q -r requirements.txt pyinstaller
pyinstaller --noconfirm Ghostint.spec
echo.
echo Pronto: dist\Ghostint.exe  (copie so esse arquivo, de duplo clique para usar)
pause
