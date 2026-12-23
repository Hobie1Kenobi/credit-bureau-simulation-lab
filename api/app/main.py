import traceback

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import SessionLocal, init_db
from app.keys import ensure_rsa_keys
from app.routers import admin, auth, b2b, disputes, lab, oauth, reports, webhooks
from app.security import LabSecurityMiddleware
from app.seed import seed_database

settings = get_settings()

app = FastAPI(
    title="Synthetic Credit Bureau Lab API",
    description=(
        "Local-only synthetic credit-bureau API for DevSecOps verification and load testing. "
        "All consumers, SSNs, addresses, and tradelines are fake. "
        "SSNs use the reserved invalid 900-xx-xxxx range."
    ),
    version="1.2.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

app.add_middleware(LabSecurityMiddleware)
if settings.hardened:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Authorization", "Content-Type"],
    )
else:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

app.include_router(lab.router)
app.include_router(auth.router)
app.include_router(oauth.router)
app.include_router(reports.router)
app.include_router(disputes.router)
app.include_router(admin.router)
app.include_router(webhooks.router)
app.include_router(b2b.router)


@app.on_event("startup")
def on_startup() -> None:
    ensure_rsa_keys()
    init_db()
    db = SessionLocal()
    try:
        seed_database(db, consumer_count=0)
    finally:
        db.close()


@app.get("/debug/config", include_in_schema=True, tags=["lab"])
def debug_config() -> dict:
    current = get_settings()
    if current.hardened:
        return JSONResponse(status_code=404, content={"detail": "Not found"})
    return {
        "lab_mode": current.lab_mode,
        "database_url": current.database_url,
        "jwt_secret": current.jwt_secret,
        "jwt_algorithm": current.jwt_algorithm,
        "jwt_expire_minutes": current.token_ttl_minutes,
        "hardened": current.hardened,
    }


@app.exception_handler(Exception)
async def unhandled_error(request: Request, exc: Exception):
    current = get_settings()
    if current.hardened:
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})
    return JSONResponse(
        status_code=500,
        content={
            "detail": str(exc),
            "path": str(request.url.path),
            "traceback": traceback.format_exc(),
        },
    )
