import os
from fastapi             import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses   import JSONResponse
from slowapi             import Limiter, _rate_limit_exceeded_handler
from slowapi.util        import get_remote_address
from slowapi.errors      import RateLimitExceeded

from app.config.settings  import settings
from app.config.database  import engine, Base
from app.models           import *


from app.routes.auth_routes     import router as auth_router
from app.routes.accounts_routes import router as accounts_router
from app.routes.other_routes    import (
    router          as tx_router,
    users_router,
    admin_router,
    audit_router,
)

os.environ.setdefault("PYTHONIOENCODING", "utf-8")


Base.metadata.create_all(bind=engine)


limiter = Limiter(key_func=get_remote_address, default_limits=[])


app = FastAPI(
    title       = "SecureBank API",
    description = "SecureBank",
    version     = "1.0.0",
    docs_url    = "/docs" if settings.DEBUG else None,
)


app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


app.add_middleware(
    CORSMiddleware,
    allow_origins     = settings.origins_list,
    allow_credentials = True,
    allow_methods     = ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers     = ["Authorization", "Content-Type"],
    expose_headers    = ["X-Total-Count"],
    max_age           = 600,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"]    = "nosniff"
    response.headers["X-Frame-Options"]           = "DENY"
    response.headers["X-XSS-Protection"]          = "1; mode=block"
    response.headers["Referrer-Policy"]           = "no-referrer"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"]   = "default-src 'self'; frame-ancestors 'none';"
    return response


app.include_router(auth_router)
app.include_router(accounts_router)
app.include_router(tx_router)
app.include_router(users_router)
app.include_router(admin_router)
app.include_router(audit_router)

# ── Health Check ─────────────────────────────
@app.get("/health")
def health():
    return {"status": "ok", "service": "SecureBank API"}

# ── Global Error Handler ─────────────────────
@app.exception_handler(Exception)
async def global_error(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"error": "خطأ في الخادم" if not settings.DEBUG else str(exc)},
    )
