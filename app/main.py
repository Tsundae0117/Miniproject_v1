from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import dashboard, devices, findings, health, reports, rules, scans
from app.bootstrap import bootstrap_database
from app.config import settings

# Setup logging
logging.basicConfig(
    level=logging.INFO if settings.debug else logging.WARNING,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("scanner.app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan event: bootstrap database and load security rulebooks."""
    logger.info("Initializing Agent-less Windows Vulnerability Scanner backend...")
    bootstrap_database()
    logger.info("Database bootstrap completed successfully.")
    yield
    logger.info("Backend shutting down.")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Agent-less Windows Network Vulnerability Scanner REST API for discovery, compliance evaluation, and dashboard metrics.",
    lifespan=lifespan,
)

# CORS configuration (explicit origins + localhost port regex for seamless Vite handshake)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routers
app.include_router(health.router)
app.include_router(scans.router)
app.include_router(devices.router)
app.include_router(findings.router)
app.include_router(rules.router)
app.include_router(dashboard.router)
app.include_router(reports.router)


@app.get("/", tags=["Root"])
def root():
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "docs": "/docs",
        "health": "/api/health",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.host, port=settings.port, reload=settings.debug)
