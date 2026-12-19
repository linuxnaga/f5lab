"""Who is asking. With logins on, the account; otherwise a name picked in the browser, which anyone can pick."""

from __future__ import annotations

import os
import re
from contextvars import ContextVar
from typing import Annotated
from urllib.parse import unquote

from fastapi import Header, HTTPException, Request

current: ContextVar[str] = ContextVar("learner", default="")
role: ContextVar[str] = ContextVar("role", default="")  # teacher, learner, or empty when logins are off

# Pages that may talk to this server: this computer and private networks on any port, plus CORS_ORIGINS.
DEFAULT_ORIGIN_REGEX = (
    r"^https?://(localhost|127\.0\.0\.1|\[::1\]|10(\.\d{1,3}){3}|192\.168(\.\d{1,3}){2}"
    r"|172\.(1[6-9]|2\d|3[01])(\.\d{1,3}){2}|[A-Za-z0-9-]+\.local)(:\d+)?$"
)


def origins() -> list[str]:
    return [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]


def origin_ok(origin: str | None) -> bool:
    """Browsers name the page a request comes from; other programs name none."""
    from services.accounts import enabled

    if not origin or origin in origins() or ("*" in origins() and not enabled()):
        return True
    return re.match(os.getenv("CORS_ORIGIN_REGEX") or DEFAULT_ORIGIN_REGEX, origin) is not None


def clean(name: str) -> str:
    return " ".join("".join(c for c in name if c.isprintable()).split())[:40]


async def set_learner(request: Request, x_learner: Annotated[str, Header(max_length=400)] = "") -> None:
    from services.accounts import COOKIE, accounts, enabled

    if not enabled():
        # The browser sends the name percent-encoded, because headers cannot carry every letter.
        current.set(clean(unquote(x_learner)))
        role.set("")
        return
    if request.method not in ("GET", "HEAD") and not origin_ok(request.headers.get("origin")):
        raise HTTPException(status_code=403, detail="this page may not use LabForge")
    user = accounts.who(request.cookies.get(COOKIE))
    current.set(user.name if user else "")
    role.set(user.role if user else "")
    if request.url.path == "/api/health":
        return
    if user is None:
        raise HTTPException(status_code=401, detail="log in first")
    if user.must_change:
        raise HTTPException(status_code=403, detail="choose your own password first")


async def teacher() -> None:
    """For what only a teacher may do. Open when logins are off, as before."""
    if role.get() == "learner":
        raise HTTPException(status_code=403, detail="only a teacher can do this")


async def deployer() -> None:
    from services.accounts import learners_may_deploy

    if role.get() == "learner" and not learners_may_deploy():
        raise HTTPException(status_code=403, detail="only a teacher can use the hypervisor; you can solve the lab in practice")


def hidden(learner: str) -> bool:
    """Whether something belongs to somebody else. A teacher sees everything."""
    return role.get() == "learner" and learner != current.get()


def mine(learner: str) -> bool:
    """With logins on, your own. Without, the picked name's, and everything when no name is picked."""
    me = current.get()
    return learner == me if role.get() else not me or learner == me
