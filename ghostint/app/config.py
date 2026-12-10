"""Configuração lida do ambiente / arquivo .env (relida a cada acesso)."""
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

# Empacotado (.exe): .env e data/ ficam ao lado do executável, não dentro do pacote temporário.
BASE_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


class Settings:
    @property
    def abuseipdb_key(self) -> str:
        return _env("ABUSEIPDB_API_KEY")

    @property
    def vt_key(self) -> str:
        return _env("VT_API_KEY")

    @property
    def greynoise_key(self) -> str:
        return _env("GREYNOISE_API_KEY")

    @property
    def urlscan_key(self) -> str:
        return _env("URLSCAN_API_KEY")

    @property
    def otx_key(self) -> str:
        return _env("OTX_API_KEY")

    @property
    def abusech_key(self) -> str:
        return _env("ABUSECH_API_KEY")

    @property
    def urlscan_visibility(self) -> str:
        v = _env("URLSCAN_VISIBILITY", "unlisted").lower()
        return v if v in ("public", "unlisted", "private") else "unlisted"

    @property
    def db_path(self) -> Path:
        return Path(_env("DB_PATH") or BASE_DIR / "data" / "history.db")

    @property
    def cache_ttl_hours(self) -> float:
        try:
            return float(_env("CACHE_TTL_HOURS", "6"))
        except ValueError:
            return 6.0

    @property
    def timeout(self) -> float:
        try:
            return float(_env("HTTP_TIMEOUT", "15"))
        except ValueError:
            return 15.0

    @property
    def enable_dns(self) -> bool:
        return _env("ENABLE_DNS_RESOLUTION", "false").lower() in ("1", "true", "yes", "sim")

    @property
    def enable_feeds(self) -> bool:
        return _env("ENABLE_FEEDS", "true").lower() in ("1", "true", "yes", "sim")

    @property
    def nvd_key(self) -> str:
        return _env("NVD_API_KEY", "")

    @property
    def host(self) -> str:
        return _env("GHOSTINT_HOST") or _env("TIA_HOST", "127.0.0.1")

    @property
    def port(self) -> int:
        try:
            return int(_env("GHOSTINT_PORT") or _env("TIA_PORT", "8000"))
        except ValueError:
            return 8000


settings = Settings()
