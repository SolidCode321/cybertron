"""FastAPI application entry point (``uvicorn app.main:app``)."""

import functools
import logging
import math
import re
import tarfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from sqlalchemy.exc import DataError

from app import __version__
from app.api import api_router
from app.core.config import get_settings
from app.detection.models import get_model_bundle

log = logging.getLogger("cybertron.api")


def _dist_file(name: str) -> Path:
    path = Path(get_settings().agent_dist_dir) / name
    if not path.is_file():
        raise HTTPException(status_code=404, detail=f"{name} is not available on this console")
    return path


_VERSION_RE = re.compile(rb'^__version__ = "([0-9]+(?:\.[0-9]+){1,3})"$', re.M)


@functools.lru_cache(maxsize=4)
def _tarball_version(path: str, mtime_ns: int) -> str | None:
    """Agent version inside the served tarball (keyed on mtime so a replaced file is re-read)."""
    try:
        with tarfile.open(path, "r:gz") as tf:
            f = tf.extractfile("agent/cybertron_agent/__init__.py")
            m = _VERSION_RE.search(f.read(65536)) if f else None
    except (OSError, tarfile.TarError, KeyError):
        return None
    return m.group(1).decode() if m else None


def _json_safe(value: Any) -> Any:
    """Make validation-error details JSON-encodable: the offending input may be NaN/Infinity
    (CT-01), which a strict JSON response cannot carry; echo it as a string instead."""
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_json_safe(v) for v in value]
    return value


async def _validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={"detail": _json_safe(jsonable_encoder(exc.errors()))},
    )


async def _data_error(_request: Request, exc: DataError) -> JSONResponse:
    """Last line of defence (CT2-01): a value the database refuses (e.g. NUL in text) is the
    caller's bad input, so answer 422 instead of a bare 500. Schemas reject these up front;
    this only catches a field that slipped through. The SQL is logged, never returned."""
    log.warning("database rejected request data: %s", exc.orig if exc.orig else exc)
    return JSONResponse(status_code=422, content={"detail": "invalid_input"})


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
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(DataError, _data_error)
    app.include_router(api_router)

    @app.get("/install.sh", include_in_schema=False)
    def install_script() -> FileResponse:
        return FileResponse(_dist_file("install.sh"), media_type="text/x-shellscript")

    @app.get("/install.ps1", include_in_schema=False)
    def install_script_windows() -> FileResponse:
        # text/plain: `irm` returns it as a string for [scriptblock]::Create
        return FileResponse(_dist_file("install.ps1"), media_type="text/plain; charset=utf-8")

    @app.get("/downloads/cybertron-agent.tar.gz", include_in_schema=False)
    def agent_tarball() -> FileResponse:
        return FileResponse(
            _dist_file("cybertron-agent.tar.gz"),
            media_type="application/gzip",
            filename="cybertron-agent.tar.gz",
        )

    @app.get("/downloads/agent-version.txt", include_in_schema=False)
    def agent_version() -> PlainTextResponse:
        # Polled hourly by every agent's updater; it reinstalls when this differs from its own.
        path = _dist_file("cybertron-agent.tar.gz")
        version = _tarball_version(str(path), path.stat().st_mtime_ns)
        if version is None:
            raise HTTPException(status_code=404, detail="agent version is not available")
        return PlainTextResponse(version + "\n")

    return app


app = create_app()
