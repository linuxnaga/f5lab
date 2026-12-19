"""Logging in, and accounts for teachers to manage. Answers 404 while logins are switched off."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from services import learners
from services.accounts import COOKIE, HOURS, AccountError, TooManyTries, User, accounts, enabled, learners_may_deploy


OPEN = {"/api/auth/me", "/api/auth/login", "/api/auth/logout"}


async def _on(request: Request) -> None:
    if not enabled():
        raise HTTPException(status_code=404, detail="logins are switched off on this server")
    if request.method != "GET" and not learners.origin_ok(request.headers.get("origin")):
        raise HTTPException(status_code=403, detail="this page may not use LabForge")
    # Asked before the body is read, so that a stranger learns nothing about these routes.
    if request.url.path not in OPEN and accounts.who(request.cookies.get(COOKIE)) is None:
        raise HTTPException(status_code=401, detail="log in first")


router = APIRouter(prefix="/api/auth", dependencies=[Depends(_on)])


def _public(u: User) -> dict[str, Any]:
    return {"name": u.name, "role": u.role, "must_change": u.must_change, "may_deploy": u.role == "teacher" or learners_may_deploy(), "created_at": u.created_at}


def _me(request: Request) -> User:
    user = accounts.who(request.cookies.get(COOKIE))
    if user is None:
        raise HTTPException(status_code=401, detail="log in first")
    return user


def _teacher(request: Request) -> User:
    user = _me(request)
    if user.role != "teacher" or user.must_change:
        raise HTTPException(status_code=403, detail="only a teacher can do this")
    return user


def _cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(COOKIE, token, max_age=HOURS * 3600, httponly=True, samesite="strict", secure=request.url.scheme == "https", path="/")


class Login(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=400)


@router.get("/me")
async def me(request: Request) -> dict[str, Any] | None:
    user = accounts.who(request.cookies.get(COOKIE))
    return _public(user) if user else None


@router.post("/login")
async def login(body: Login, request: Request, response: Response) -> dict[str, Any]:
    try:
        token = await run_in_threadpool(accounts.login, body.name, body.password)
    except TooManyTries as exc:
        raise HTTPException(status_code=429, detail=str(exc))
    except AccountError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    _cookie(request, response, token)
    return _public(accounts.who(token))  # type: ignore[arg-type]


@router.post("/logout")
async def logout(request: Request, response: Response) -> dict[str, bool]:
    accounts.logout(request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


class NewPassword(BaseModel):
    old: str = Field(max_length=400)
    new: str = Field(max_length=400)


@router.post("/password")
async def change_password(body: NewPassword, request: Request, response: Response) -> dict[str, Any]:
    user = _me(request)
    try:
        await run_in_threadpool(accounts.login, user.name, body.old)
        if body.new == body.old:
            raise AccountError("choose a password that is not the old one")
        await run_in_threadpool(accounts.set_password, user.name, body.new)
        token = await run_in_threadpool(accounts.login, user.name, body.new)  # every other session has ended
    except TooManyTries as exc:
        raise HTTPException(status_code=429, detail=str(exc))
    except AccountError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    _cookie(request, response, token)
    return _public(accounts.who(token))  # type: ignore[arg-type]


class NewUser(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    role: Literal["teacher", "learner"] = "learner"


@router.get("/users")
async def users(request: Request) -> list[dict[str, Any]]:
    _teacher(request)
    return [_public(u) for u in accounts.all()]


@router.post("/users")
async def add_user(body: NewUser, request: Request) -> dict[str, str]:
    """A new account with a made-up password, shown once. Its owner chooses another one at the first login."""
    _teacher(request)
    try:
        return {"name": learners.clean(body.name), "password": await run_in_threadpool(accounts.add, body.name, body.role)}
    except AccountError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


class Who(BaseModel):
    name: str = Field(max_length=80)


@router.post("/users/reset")
async def reset_user(body: Who, request: Request) -> dict[str, str]:
    _teacher(request)
    try:
        return {"name": body.name, "password": await run_in_threadpool(accounts.set_password, body.name, None)}
    except AccountError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/users/remove")
async def remove_user(body: Who, request: Request) -> dict[str, bool]:
    """Removes the account. The person's labs and scores stay, for the class report."""
    if learners.clean(body.name).casefold() == _teacher(request).name.casefold():
        raise HTTPException(status_code=422, detail="you cannot remove your own account")
    try:
        accounts.remove(body.name)
    except AccountError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"deleted": True}
