"""Optional accounts for LabForge: teachers and learners. Off unless LABFORGE_LOGIN=true.

Passwords are kept as scrypt hashes in accounts.json in the data folder. Sessions live in memory, so a restart
logs everyone out. The first teacher is made on the server itself, with accounts_cli.py.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from services.lab_store import DATA_DIR, now
from services.learners import clean

COOKIE, HOURS = "labforge_session", 12
MIN_PASSWORD, MAX_PASSWORD = 10, 200
TRIES, WINDOW = 5, 15 * 60
N, R, P = 2**15, 8, 1


def enabled() -> bool:
    return os.getenv("LABFORGE_LOGIN", "").lower() in ("1", "true", "yes", "on")


def learners_may_deploy() -> bool:
    return os.getenv("LABFORGE_LEARNERS_DEPLOY", "").lower() in ("1", "true", "yes", "on")


class AccountError(ValueError):
    pass


class TooManyTries(AccountError):
    pass


@dataclass
class User:
    name: str
    role: str  # teacher or learner
    password: str  # salt$hash
    must_change: bool = False
    created_at: str = ""


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=64 * 1024 * 1024, dklen=32)


def make_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{base64.b64encode(salt).decode()}${base64.b64encode(_hash(password, salt)).decode()}"


def matches(password: str, stored: str) -> bool:
    salt, _, digest = stored.partition("$")
    return hmac.compare_digest(_hash(password, base64.b64decode(salt)), base64.b64decode(digest))


NOBODY = make_hash(secrets.token_urlsafe(16))  # checked for unknown names, so that they take as long as known ones


def check_password(password: str) -> None:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise AccountError(f"use a password of {MIN_PASSWORD} to {MAX_PASSWORD} characters")


class Accounts:
    def __init__(self, root: Path = DATA_DIR) -> None:
        self.file = root / "accounts.json"
        self._users: dict[str, User] = {}
        self._sessions: dict[str, tuple[str, float]] = {}  # hash of the token -> (name, end)
        self._failed: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self.load()

    def load(self) -> None:
        if self.file.exists():
            self._users = {u["name"].casefold(): User(**u) for u in json.loads(self.file.read_text(encoding="utf-8"))}

    def _save(self) -> None:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.file.with_suffix(".new")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump([asdict(u) for u in self._users.values()], fh, indent=2)
        tmp.replace(self.file)

    # ------------------------------------------------------------ people
    def get(self, name: str) -> User | None:
        return self._users.get(clean(name).casefold())

    def all(self) -> list[User]:
        return sorted(self._users.values(), key=lambda u: (u.role != "teacher", u.name.casefold()))

    def add(self, name: str, role: str, password: str | None = None) -> str:
        """Adds a person. Without a password one is made up, returned once, and has to be changed."""
        name = clean(name)
        if not name:
            raise AccountError("give a name")
        if role not in ("teacher", "learner"):
            raise AccountError("the role is teacher or learner")
        if password is not None:
            check_password(password)
        with self._lock:
            if name.casefold() in self._users:
                raise AccountError(f"there is already an account called {name}")
            word = password or secrets.token_urlsafe(12)
            self._users[name.casefold()] = User(name, role, make_hash(word), must_change=password is None, created_at=now())
            self._save()
        return word

    def set_password(self, name: str, password: str | None) -> str:
        if password is not None:
            check_password(password)
        with self._lock:
            user = self.get(name)
            if user is None:
                raise AccountError("no such account")
            word = password or secrets.token_urlsafe(12)
            user.password, user.must_change = make_hash(word), password is None
            self._save()
            self._end(user.name)
            self._failed.pop(user.name.casefold(), None)
        return word

    def remove(self, name: str) -> None:
        with self._lock:
            user = self.get(name)
            if user is None:
                raise AccountError("no such account")
            if user.role == "teacher" and sum(u.role == "teacher" for u in self._users.values()) == 1:
                raise AccountError("this is the only teacher: add another one first")
            del self._users[user.name.casefold()]
            self._save()
            self._end(user.name)

    # ------------------------------------------------------------ sessions
    def _end(self, name: str) -> None:
        self._sessions = {k: v for k, v in self._sessions.items() if v[0] != name}

    def login(self, name: str, password: str) -> str:
        """A session token, or an error that does not say whether the name exists."""
        key, at = clean(name).casefold(), time.monotonic()
        with self._lock:
            recent = [t for t in self._failed.get(key, []) if at - t < WINDOW]
            if len(recent) >= TRIES:
                raise TooManyTries("too many tries for this name; wait a quarter of an hour, or ask a teacher to reset the password")
            user = self._users.get(key)
        good = matches(password[:MAX_PASSWORD], user.password if user else NOBODY) and user is not None
        with self._lock:
            if not good:
                if len(self._failed) > 5000:
                    self._failed.clear()
                self._failed[key] = [*recent, at]
                raise AccountError("the name or the password is not right")
            self._failed.pop(key, None)
            token = secrets.token_urlsafe(32)
            self._sessions = {k: v for k, v in self._sessions.items() if v[1] > at}
            self._sessions[self._key(token)] = (user.name, at + HOURS * 3600)  # type: ignore[union-attr]
        return token

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def who(self, token: str | None) -> User | None:
        name, end = self._sessions.get(self._key(token or ""), ("", 0.0))
        return self.get(name) if name and end > time.monotonic() else None

    def logout(self, token: str | None) -> None:
        with self._lock:
            self._sessions.pop(self._key(token or ""), None)


accounts = Accounts()
