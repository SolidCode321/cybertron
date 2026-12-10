"""FastAPI application entry point (``uvicorn app.main:app``)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from app import __version__
from app.api import api_router
from app.core.config import get_settings
from app.detection.models import get_model_bundle


def _dist_file(name: str) -> Path:
    path = Path(get_settings().agent_dist_dir) / name
    if not path.is_file():
        raise HTTPException(status_code=404, detail=f"{name} is not available on this console")
    return path


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    get_model_bundle()  # load (and validate) MODEL_DIR at startup, for GET /model
    yield


def create_app() -> FastAPI:
    get_settings()  # fail fast on invalid configuration (e.g. weak SECRET_KEY in prod)
    app = FastAPI(
        title="CyberTron Console",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=_lifespan,
    )
    app.include_router(api_router)

    @app.get("/install.sh", include_in_schema=False)
    def install_script() -> FileResponse:
        return FileResponse(_dist_file("install.sh"), media_type="text/x-shellscript")

    @app.get("/downloads/cybertron-agent.tar.gz", include_in_schema=False)
    def agent_tarball() -> FileResponse:
        return FileResponse(
            _dist_file("cybertron-agent.tar.gz"),
            media_type="application/gzip",
            filename="cybertron-agent.tar.gz",
        )

    return app


app = create_app()
