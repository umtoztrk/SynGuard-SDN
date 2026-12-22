"""Credentials for the controller → inference link."""
import os
from pathlib import Path
import re
import secrets


def controller_key(env, env_file=None):
    key = env.get("CONTROLLER_API_KEY")
    others = {env.get("SERVICE_API_KEY"), env.get("JWT_SECRET")}
    if env_file is not None and env_file.is_file():
        # Treat .env as data. Compare literal keys without exporting any other setting.
        values = []
        for line in env_file.read_text(encoding="utf-8-sig").splitlines():
            name, sep, value = line.partition("=")
            if sep and name.strip() == "CONTROLLER_API_KEY":
                values.append(value.strip())
            elif sep and name.strip() in ("SERVICE_API_KEY", "JWT_SECRET"):
                others.add(value.strip().strip("'\""))
        if key is None and len(values) == 1:
            key = values[0]
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", key or ""):
        raise RuntimeError("Set CONTROLLER_API_KEY to a new unquoted random key (see .env.example)")
    if key in others:
        raise RuntimeError("CONTROLLER_API_KEY must be separate from other secrets")
    return key


def host_key():
    return controller_key(os.environ, Path(__file__).with_name(".env"))


def inference_app():
    # Keep FastAPI off the Mininet controller's dependency path.
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse

    key = controller_key(os.environ).encode("ascii")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def authenticate(request, call_next):
        # Check the caller before FastAPI parses the request body or starts inference.
        supplied = request.headers.getlist("X-Controller-Key")
        if len(supplied) != 1 or not secrets.compare_digest(supplied[0].encode("latin-1"), key):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        return await call_next(request)

    return app
