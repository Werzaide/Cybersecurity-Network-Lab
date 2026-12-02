"""Local REST API for capture metadata and alert review."""

from contextlib import asynccontextmanager
from ipaddress import ip_address
from typing import Literal
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .store import Store


def normalized_ip(value):
    if value is None:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        raise HTTPException(422, "Invalid IP address") from None


class Review(BaseModel):
    status: Literal["new", "investigating", "resolved", "false_positive"]


def create_app(store=None):
    store = store or Store()

    @asynccontextmanager
    async def lifespan(app):
        store.initialize()
        yield

    app = FastAPI(title="Cybersecurity Network Lab", version="0.4.0", lifespan=lifespan, docs_url=None, redoc_url=None)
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
               status: Literal["new", "investigating", "resolved", "false_positive"] | None = None,
               limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        return store.alerts(severity, rule, normalized_ip(ip), capture_id, limit, offset, status)

    @app.get("/api/detections/recent")
    def recent_detections():
        return store.recent_detections()

    @app.get("/api/sensors")
    def sensors():
        return store.sensor_status()

    @app.get("/api/traffic")
    def traffic(limit: int = Query(60, ge=1, le=200)):
        return store.traffic(limit)

    @app.patch("/api/alerts/{capture_id}/{ordinal}/review")
    def review(capture_id: str, ordinal: int, body: Review, request: Request):
        # Local-only mutation: reject cross-origin browser requests and simple forms.
        origin = request.headers.get("origin")
        expected = f"{request.url.scheme}://{request.headers.get('host')}"
        if request.headers.get("x-aegis-local") != "1" or (origin and origin != expected):
            raise HTTPException(403, "Local dashboard request required")
        if not store.review(capture_id, ordinal, body.status):
            raise HTTPException(404, "Alert not found")
        return {"status": body.status}

    @app.get("/api/export")
    def export():
        from fastapi.responses import JSONResponse
        return JSONResponse({"summary": store.summary(), "alerts": store.alerts(limit=200),
                             "alert_limit": 200},
                            headers={"Content-Disposition": 'attachment; filename="aegis-report.json"'})

    dist = Path(__file__).resolve().parents[1] / "frontend" / "dist"
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")
    if (dist / "swagger").is_dir():
        app.mount("/swagger", StaticFiles(directory=dist / "swagger"), name="swagger")

    def build_instructions():
        return HTMLResponse("<h1>Cybersecurity Network Lab</h1>"
                            "<p>Build the local frontend: npm --prefix frontend install "
                            "and npm --prefix frontend run build. Restart the server.</p>"
                            '<p><a href="/api/summary">JSON summary</a> · '
                            '<a href="/openapi.json">OpenAPI schema</a></p>')

    @app.get("/", include_in_schema=False)
    def dashboard():
        if (dist / "index.html").is_file():
            return FileResponse(dist / "index.html")
        return build_instructions()

    @app.get("/docs", include_in_schema=False)
    def docs():
        if (dist / "swagger" / "swagger-ui-bundle.js").is_file() and (dist / "swagger" / "swagger-ui.css").is_file():
            return get_swagger_ui_html(
                openapi_url=app.openapi_url, title=app.title + " - Swagger UI",
                swagger_js_url="/swagger/swagger-ui-bundle.js",
                swagger_css_url="/swagger/swagger-ui.css",
                swagger_favicon_url="/swagger/favicon-32x32.png",
                swagger_ui_parameters={"validatorUrl": None},
            )
        return build_instructions()

    return app


app = create_app()
