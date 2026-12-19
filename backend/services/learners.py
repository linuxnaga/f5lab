"""Who is learning. A name picked in the browser, not a login: anyone can pick any name."""

from __future__ import annotations

from contextvars import ContextVar
from typing import Annotated
from urllib.parse import unquote

from fastapi import Header

current: ContextVar[str] = ContextVar("learner", default="")


def clean(name: str) -> str:
    return " ".join("".join(c for c in name if c.isprintable()).split())[:40]


async def set_learner(x_learner: Annotated[str, Header(max_length=400)] = "") -> None:
    """The browser sends the name percent-encoded, because headers cannot carry every letter."""
    current.set(clean(unquote(x_learner)))


def mine(learner: str) -> bool:
    """Without a name picked, everything is shown, as before there were names."""
    me = current.get()
    return not me or learner == me
