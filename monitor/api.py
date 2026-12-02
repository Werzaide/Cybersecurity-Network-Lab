"""Read-only local REST API for imported capture metadata."""

from contextlib import asynccontextmanager
from ipaddress import ip_address
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .store import Store


def normalized_ip(value):
    if value is None:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        raise HTTPException(422, "Invalid IP address") from None


def create_app(store=None):
    store = store or Store()

    @asynccontextmanager
    async def lifespan(app):
        store.initialize()
        yield

    app = FastAPI(title="Cybersecurity Network Lab", version="0.1.0", lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]", "testserver"])

    @app.middleware("http")
    async def private_response(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/api/health")
    def health():
        with store.connect() as db:
            store.execute(db, "SELECT 1")
        return {"status": "ok", "database": store.backend}

    @app.get("/api/summary")
    def summary():
        return store.summary()

    @app.get("/api/captures")
    def captures(protocol: str | None = Query(None, max_length=40),
                 ip: str | None = Query(None, max_length=64),
                 limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        return store.captures(protocol, normalized_ip(ip), limit, offset)

    @app.get("/api/captures/{capture_id}")
    def capture(capture_id: str):
        result = store.capture(capture_id)
        if result is None:
            raise HTTPException(404, "Capture not found")
        return result

    @app.get("/api/alerts")
    def alerts(severity: Literal["low", "medium", "high"] | None = None,
               rule: str | None = Query(None, max_length=80),
               ip: str | None = Query(None, max_length=64),
               capture_id: str | None = Query(None, max_length=64),
               limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        return store.alerts(severity, rule, normalized_ip(ip), capture_id, limit, offset)

    return app


app = create_app()
