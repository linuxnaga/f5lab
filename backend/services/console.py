"""Interactive terminal sessions bridged to a browser WebSocket (xterm.js)."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import pty
import shlex
import signal
import struct
import termios
from abc import ABC, abstractmethod
from typing import Any

import asyncssh
from fastapi import WebSocket, WebSocketDisconnect

from models.deployment import HypervisorConnection, HypervisorKind
from services.lab_store import LabRecord
from services.remote import ssh_connect_kwargs


class TerminalSession(ABC):
    @abstractmethod
    async def start(self, cols: int, rows: int) -> None: ...

    @abstractmethod
    async def read(self) -> str:
        """Return the next chunk of output, or '' at EOF."""

    @abstractmethod
    async def write(self, data: str) -> None: ...

    @abstractmethod
    async def resize(self, cols: int, rows: int) -> None: ...

    @abstractmethod
    async def close(self) -> None: ...


class SSHTerminal(TerminalSession):
    """SSH shell, optionally tunnelled through a jump host, optionally running a fixed command."""

    def __init__(self, target: dict[str, Any], jump: dict[str, Any] | None = None, command: str | None = None) -> None:
        self.target = target
        self.jump = jump
        self.command = command
        self._jump_conn: asyncssh.SSHClientConnection | None = None
        self._conn: asyncssh.SSHClientConnection | None = None
        self._process: asyncssh.SSHClientProcess | None = None

    async def start(self, cols: int, rows: int) -> None:
        kwargs = dict(self.target)
        if self.jump:
            self._jump_conn = await asyncssh.connect(**self.jump)
            kwargs["tunnel"] = self._jump_conn
        self._conn = await asyncssh.connect(**kwargs)
        self._process = await self._conn.create_process(
            self.command, term_type="xterm-256color", term_size=(cols, rows), encoding="utf-8", errors="replace"
        )

    async def read(self) -> str:
        assert self._process is not None
        return await self._process.stdout.read(4096)

    async def write(self, data: str) -> None:
        assert self._process is not None
        self._process.stdin.write(data)

    async def resize(self, cols: int, rows: int) -> None:
        if self._process is not None:
            self._process.change_terminal_size(cols, rows)

    async def close(self) -> None:
        if self._process is not None:
            self._process.close()
        for conn in (self._conn, self._jump_conn):
            if conn is not None:
                conn.close()


class LocalPtyTerminal(TerminalSession):
    """Runs a local command (e.g. docker exec -it) under a pseudo terminal."""

    def __init__(self, argv: list[str]) -> None:
        self.argv = argv
        self._fd: int | None = None
        self._proc: asyncio.subprocess.Process | None = None
        self._queue: asyncio.Queue[str] = asyncio.Queue()

    async def start(self, cols: int, rows: int) -> None:
        master, slave = pty.openpty()
        self._set_size(slave, cols, rows)
        self._proc = await asyncio.create_subprocess_exec(
            *self.argv, stdin=slave, stdout=slave, stderr=slave, start_new_session=True
        )
        os.close(slave)
        self._fd = master
        os.set_blocking(master, False)
        asyncio.get_running_loop().add_reader(master, self._on_readable)

    def _on_readable(self) -> None:
        assert self._fd is not None
        try:
            data = os.read(self._fd, 4096)
        except OSError:
            data = b""
        if not data:
            asyncio.get_running_loop().remove_reader(self._fd)
        self._queue.put_nowait(data.decode(errors="replace"))

    @staticmethod
    def _set_size(fd: int, cols: int, rows: int) -> None:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    async def read(self) -> str:
        return await self._queue.get()

    async def write(self, data: str) -> None:
        if self._fd is not None:
            os.write(self._fd, data.encode())

    async def resize(self, cols: int, rows: int) -> None:
        if self._fd is not None:
            self._set_size(self._fd, cols, rows)
            if self._proc is not None:
                try:
                    os.killpg(self._proc.pid, signal.SIGWINCH)
                except (ProcessLookupError, PermissionError):
                    # Already exited. macOS answers EPERM, not ESRCH, for a group whose only member
                    # has exited but not been reaped yet.
                    pass

    async def close(self) -> None:
        if self._fd is not None:
            try:
                asyncio.get_running_loop().remove_reader(self._fd)
            except (ValueError, RuntimeError):
                pass
            os.close(self._fd)
            self._fd = None
        if self._proc is not None and self._proc.returncode is None:
            try:
                os.killpg(self._proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                # Already exited (macOS answers EPERM for an exited, unreaped group).
                pass


def _bigip_login(conn: HypervisorConnection, host: str) -> dict[str, Any]:
    return {
        "host": host,
        "username": conn.bigip_username,
        "password": conn.secret("bigip_password"),
        "known_hosts": None,
        "connect_timeout": 15,
    }


def build_terminal(record: LabRecord, node_id: str) -> TerminalSession:
    state, conn = record.deployment, record.connection
    if state is None or conn is None:
        raise LookupError("lab is not deployed in this server session")
    target = state.console_targets.get(node_id)
    if not target:
        raise LookupError(f"node {node_id} has no console")
    kind, _, address = target.partition(":")
    local_clab = conn.kind == HypervisorKind.CONTAINERLAB and (conn.local or not conn.host or conn.host in ("localhost", "127.0.0.1"))

    if kind == "bigip":
        host = address.split(":", 1)[1] if address.startswith("ssh:") else address
        jump = None
        if conn.kind == HypervisorKind.CONTAINERLAB and not local_clab:
            jump = ssh_connect_kwargs(conn)
        return SSHTerminal(_bigip_login(conn, host), jump=jump)

    if kind == "docker":
        shell = "command -v bash >/dev/null && exec bash || exec sh"
        if local_clab:
            prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            return LocalPtyTerminal(prefix + ["docker", "exec", "-it", address, "sh", "-c", shell])
        cmd = f"sudo -n docker exec -it {shlex.quote(address)} sh -c {shlex.quote(shell)}"
        if conn.username == "root":
            cmd = cmd.replace("sudo -n ", "")
        return SSHTerminal(ssh_connect_kwargs(conn), command=cmd)

    if kind == "ssh":
        username = "ubuntu" if conn.kind == HypervisorKind.AWS else "labforge"
        login: dict[str, Any] = {"host": address, "username": username, "known_hosts": None, "connect_timeout": 15}
        if conn.ssh_private_key is not None:
            login["client_keys"] = [asyncssh.import_private_key(conn.secret("ssh_private_key"))]
        else:
            login["password"] = conn.secret("bigip_password")
        return SSHTerminal(login)

    raise LookupError(f"unsupported console target {target}")


async def bridge(websocket: WebSocket, terminal: TerminalSession) -> None:
    """Protocol: client sends JSON {type: 'input', data} or {type: 'resize', cols, rows}; server sends raw text frames."""
    cols, rows = 120, 32
    try:
        await terminal.start(cols, rows)
    except Exception as exc:
        await websocket.send_text(f"\r\n\x1b[31mConsole connection failed: {type(exc).__name__}: {exc}\x1b[0m\r\n")
        await websocket.close()
        return

    async def pump_output() -> None:
        while True:
            chunk = await terminal.read()
            if not chunk:
                await websocket.send_text("\r\n\x1b[33m[session closed]\x1b[0m\r\n")
                await websocket.close()
                return
            await websocket.send_text(chunk)

    async def pump_input() -> None:
        while True:
            message = await websocket.receive_text()
            try:
                payload = json.loads(message)
            except json.JSONDecodeError:
                await terminal.write(message)
                continue
            if payload.get("type") == "input":
                await terminal.write(str(payload.get("data", "")))
            elif payload.get("type") == "resize":
                await terminal.resize(int(payload.get("cols", cols)), int(payload.get("rows", rows)))

    tasks = [asyncio.create_task(pump_output()), asyncio.create_task(pump_input())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except WebSocketDisconnect:
        pass
    finally:
        for task in tasks:
            task.cancel()
        await terminal.close()
