"""F5 LabForge AI backend entry point.

Run with:  python -m uvicorn main:app --env-file .env --reload --port 8005   (from the backend/ directory)
"""

from __future__ import annotations

import logging
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.assist import router as assist_router
from api.auth import router as auth_router
from api.classroom import router as class_router
from api.learn import router as learn_router
from api.protodiff import router as protodiff_router
from api.realityreplay import router as realityreplay_router
from api.routes import router, ws_router
from services.accounts import enabled as logins
from services.learners import DEFAULT_ORIGIN_REGEX
from services.learners import origins as allowed_origins

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")

app = FastAPI(title="F5 LabForge AI", version="1.0.0", description="Generate and deploy F5 BIG-IP troubleshooting labs")

# Browsers send a CORS preflight before the UI's JSON calls. Any origin not allowed here gets
# "400 Disallowed CORS origin", so by default every localhost / 127.0.0.1 / private-LAN port is
# accepted (covers `next dev` falling back to 3001, or opening the UI by LAN IP).
# CORS_ORIGINS adds exact origins; CORS_ORIGINS=* allows any origin.
origins = allowed_origins()
allow_all = "*" in origins and not logins()  # a login must not work from any page on the web
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if allow_all else [o for o in origins if o != "*"],
    allow_origin_regex=None if allow_all else os.getenv("CORS_ORIGIN_REGEX", DEFAULT_ORIGIN_REGEX),
    allow_credentials=not allow_all,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],  # download names, such as a ProtoDiff report's
)

app.include_router(router)
app.include_router(learn_router)
app.include_router(class_router)
app.include_router(assist_router)
app.include_router(auth_router)
app.include_router(protodiff_router)
app.include_router(realityreplay_router)
app.include_router(ws_router)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8005")))
