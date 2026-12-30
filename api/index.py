"""
OUTLOOP WAF - FastAPI Entry Point

Perimeter-Grade Web Attack Protection with middleware-based request inspection.
Configured for Vercel serverless deployment.
"""

import mimetypes
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from api.core import assets
from api.core.logic import get_service
from api.routes import admin, events, gravity, health, metrics, secure
from api.schemas import INSPECTED, VersionResponse
from api.utils.logger import get_logger
from api.waf.engine import waf_engine
from api.waf.middleware import WAFMiddleware

logger = get_logger(__name__)

get_service()  # starts the uptime clock

STATIC_DIR = assets.STATIC_DIR

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize application components on startup."""
    logger.info("WAF Application starting up...")
    logger.info("Security middleware initialized")
    logger.info(f"Static files directory: {STATIC_DIR}")
    yield
    logger.info("WAF Application shutting down...")


API_DESCRIPTION = """
A web application firewall that runs as middleware in front of a FastAPI app.

**Every request is inspected** except these paths: `/api/health`, `/api/metrics`,
`/api/events/threats`, the API documentation and static files. An inspected
request that matches a rule gets a `403`. Its body names the rule only on
`/api/secure/test`.

**Rate limits** for each IP address: 20 requests a second and 300 a minute, then
`429`. Admin routes are not rate limited.

**Admin routes** need the `X-Admin-Key` header. In Swagger UI, press *Authorize*
to set it for all requests.
"""

app = FastAPI(
    title="OUTLOOP WAF",
    description=API_DESCRIPTION,
    version="1.0.0",
    # The docs pages are served below: the built-in ones load their scripts from a CDN
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
    openapi_tags=[
        {"name": "Sandbox", "description": "Send text through the firewall and see the verdict."},
        {"name": "Threat stream", "description": "Follow blocked requests as they happen."},
        {"name": "Admin", "description": "Manage the blocklist and read the rules. Needs the admin key."},
        {"name": "Health", "description": "Status for monitors and load balancers."},
        {"name": "Metrics", "description": "Numbers for Prometheus."},
        {"name": "Gravity", "description": "Standard physics."},
    ],
    generate_unique_id_function=lambda route: route.name,
    lifespan=lifespan
)

# CORS configuration for frontend integration
ALLOWED_ORIGINS = os.getenv(
    "ALLOWED_ORIGINS",
    "https://outloop-waf.vercel.app,http://localhost:3000"
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in ALLOWED_ORIGINS],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# WAF Middleware - Core security layer
app.add_middleware(WAFMiddleware, engine=waf_engine)

# Route registration
app.include_router(health.router, prefix="/api", tags=["Health"])
app.include_router(secure.router, prefix="/api", tags=["Sandbox"])
app.include_router(gravity.router, prefix="/api", tags=["Gravity"])
app.include_router(admin.router)
app.include_router(events.router)
app.include_router(metrics.router)

# Serve static assets (CSS, JS, fonts, images). The system MIME table is not
# reliable everywhere (Windows maps .js to text/plain), so set the types we use.
for _type, _suffix in {
    "text/css": ".css",
    "application/javascript": ".js",
    "application/json": ".json",
    "image/svg+xml": ".svg",
    "font/woff2": ".woff2",
}.items():
    mimetypes.add_type(_type, _suffix)


@app.api_route("/static/style.css", methods=["GET", "HEAD"], include_in_schema=False)
@app.api_route("/api/static/style.css", methods=["GET", "HEAD"], include_in_schema=False)
async def serve_css() -> Response:
    """Serve the main stylesheet with versioned font links."""
    return Response(assets.render("style.css"), media_type="text/css")


@app.api_route("/static/app.js", methods=["GET", "HEAD"], include_in_schema=False)
@app.api_route("/api/static/app.js", methods=["GET", "HEAD"], include_in_schema=False)
async def serve_js() -> FileResponse:
    """Serve the main controller script with explicit MIME type."""
    return FileResponse(STATIC_DIR / "app.js", media_type="application/javascript")


@app.get("/favicon.ico", include_in_schema=False)
async def serve_favicon() -> FileResponse:
    """Browsers and feed readers ask for this path without reading the page."""
    return FileResponse(STATIC_DIR / "brand" / "favicon-32.png", media_type="image/png")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get(
    "/api/version", tags=["Health"], summary="Get the version", response_model=VersionResponse, responses=INSPECTED
)
async def get_version():
    """The API version and the name of the dashboard build."""
    return {"version": "1.0.0", "build": "terminal-ui-v2"}


@app.get("/api/docs", include_in_schema=False)
async def serve_swagger_ui() -> HTMLResponse:
    """Swagger UI in the dashboard theme, with every file served from this site."""
    return HTMLResponse(assets.render("docs/swagger.html"), headers={"Cache-Control": "no-store"})


@app.get("/api/redoc", include_in_schema=False)
async def serve_redoc() -> HTMLResponse:
    """ReDoc in the dashboard theme, with every file served from this site."""
    return HTMLResponse(assets.render("docs/redoc.html"), headers={"Cache-Control": "no-store"})


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def serve_frontend() -> HTMLResponse:
    """Serve the dashboard. The page is never cached, the assets it links to always are."""
    return HTMLResponse(
        assets.render("index.html"),
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0"
        }
    )


# Vercel automatically detects the FastAPI 'app' variable for serverless functions
