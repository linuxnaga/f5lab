"""The RealityReplay tab: turn a capture into a mock server that fails the same way.

The page and its requests are RealityReplay's own Studio (../realityreplay), served here so that the tab needs no
second server. Nothing is kept: the page holds the capture and sends it back with each request. Work on large
captures and the visitor's own search patterns run on this server, so with logins on only a teacher may use it.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from services import learners
from services.accounts import learners_may_deploy
from services.siblings import find

find("realityreplay", "server")

from realityreplay import __version__  # noqa: E402
from realityreplay.server import router as studio_router  # noqa: E402
from realityreplay.server import studio_page  # noqa: E402

PREFIX = "/api/realityreplay"


async def _allowed(request: Request) -> None:
    if request.method not in ("GET", "HEAD") and not learners.origin_ok(request.headers.get("origin")):
        raise HTTPException(status_code=403, detail="this page may not use RealityReplay")
    if learners.role.get() == "learner" and not learners_may_deploy():
        raise HTTPException(status_code=403, detail="only a teacher can use RealityReplay on this server")


router = APIRouter(prefix=PREFIX, dependencies=[Depends(learners.set_learner), Depends(_allowed)])


@router.get("/info")
async def info() -> dict[str, str]:
    """Lets the tab tell a backend that has RealityReplay from an older one."""
    return {"version": __version__}


@router.get("/studio", response_class=HTMLResponse)
async def studio(request: Request) -> HTMLResponse:
    """The page, for a frame in the toolkit. The Referer says which toolkit address is asking to show it."""
    parts = urlsplit(request.headers.get("referer") or "")
    page = f"{parts.scheme}://{parts.netloc}"
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-\[\]:]+", page) or not learners.origin_ok(page):
        raise HTTPException(status_code=403, detail="open RealityReplay from the toolkit's RealityReplay tab")
    return studio_page(PREFIX, frame=page)


router.include_router(studio_router)
