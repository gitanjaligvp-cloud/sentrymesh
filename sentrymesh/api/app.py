"""FastAPI application factory and middleware configuration for SentryMesh."""

from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from sentrymesh.api.alerts import router as alerts_router
from sentrymesh.api.cluster import router as cluster_router
from sentrymesh.api.auth import router as auth_router
from sentrymesh.api.findings import router as findings_router
from sentrymesh.api.health import router as health_router
from sentrymesh.api.llm import router as llm_router
from sentrymesh.api.paths import router as paths_router
from sentrymesh.api.rules import router as rules_router
from sentrymesh.api.runtime import router as runtime_router
from sentrymesh.api.scans import router as scans_router
from sentrymesh.auth import ensure_admin_user
from sentrymesh.db import get_db, init_db
from sentrymesh.runtime.collector import RuntimeCollector

logger = logging.getLogger("sentrymesh")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: initialize database and ensure default admin user exists."""
    try:
        init_db()
        with get_db() as conn:
            ensure_admin_user(conn)
    except Exception as e:
        logger.error(f"Failed during startup initialization: {e}")

    collector = None
    if os.environ.get("SM_COLLECTOR", "true").strip().lower() not in ("0", "false", "no"):
        collector = RuntimeCollector()
        collector.start()
    try:
        yield
    finally:
        if collector:
            collector.stop()


def create_app() -> FastAPI:
    """Create and configure the SentryMesh FastAPI application."""
    app = FastAPI(
        title="SentryMesh API",
        description="Multi-layer security finding correlation engine for Kubernetes",
        version="0.1.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # CORS configuration
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Register API routers
    app.include_router(health_router)
    app.include_router(cluster_router)
    app.include_router(auth_router)
    app.include_router(scans_router)
    app.include_router(paths_router)
    app.include_router(findings_router)
    app.include_router(alerts_router)
    app.include_router(rules_router)
    app.include_router(llm_router)
    app.include_router(runtime_router)

    # Static files mounting
    static_dir = Path(__file__).resolve().parent.parent / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        @app.get("/", include_in_schema=False)
        async def serve_index():
            index_file = static_dir / "index.html"
            if index_file.is_file():
                return FileResponse(index_file)
            return JSONResponse({"message": "SentryMesh API running. See /docs for Swagger documentation."})

    # Consistent JSON error handler
    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "status_code": exc.status_code},
        )

    return app


app = create_app()
