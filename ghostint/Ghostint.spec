# PyInstaller: pyinstaller Ghostint.spec  ->  dist/Ghostint.exe (Windows) ou dist/Ghostint (Linux/macOS)
from PyInstaller.utils.hooks import collect_submodules

hidden = collect_submodules("uvicorn") + collect_submodules("app") + ["defusedxml", "defusedxml.ElementTree"]
a = Analysis(["launcher.py"], pathex=["."], datas=[("app/static", "app/static"), (".env.example", ".")], hiddenimports=hidden)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="Ghostint", icon="app/static/favicon.ico", console=True, upx=False)
