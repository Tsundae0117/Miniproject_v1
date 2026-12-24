from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

# Define base paths (supports both flat-root layout and split backend/database layout)
APP_DIR = Path(__file__).resolve().parent
BACKEND_DIR = APP_DIR.parent
PROJECT_ROOT = BACKEND_DIR.parent
DATABASE_DIR = BACKEND_DIR if (BACKEND_DIR / "db.py").exists() else (PROJECT_ROOT / "database")
WIN_CHECKS_DIR = BACKEND_DIR if (BACKEND_DIR / "cve_rules.csv").exists() else (PROJECT_ROOT / "win_checks_module")

# Ensure database and win_checks directories are on sys.path
for _d in (BACKEND_DIR, DATABASE_DIR, WIN_CHECKS_DIR):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))


class Settings(BaseSettings):
    app_name: str = "Agent-less Windows Vulnerability & Network Scanner API"
    app_version: str = "1.0.0"
    debug: bool = True
    host: str = "0.0.0.0"
    port: int = 8000

    # Path to SQLite database
    vulnscan_db: Path = DATABASE_DIR / "vulnscan.db"

    # Nmap executable path
    nmap_path: str = "nmap"

    # Default ports to scan (Windows services + remote management)
    default_ports: str = "80,88,135,139,389,443,445,636,3389,5985,5986"

    # Scanner limits
    max_hosts_per_scan: int = 256
    default_winrm_timeout: int = 15

    # CORS settings
    cors_origins: List[str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]

    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()

# Ensure VULNSCAN_DB environment variable points to our active database
os.environ["VULNSCAN_DB"] = str(settings.vulnscan_db)
