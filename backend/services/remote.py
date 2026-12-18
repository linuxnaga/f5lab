"""Run commands and copy files either on the API host or on a remote Linux host over SSH."""

from __future__ import annotations

import asyncio
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

import asyncssh

from models.deployment import HypervisorConnection


@dataclass
class CommandResult:
    exit_status: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.exit_status == 0

    def output(self) -> str:
        return (self.stdout + ("\n" + self.stderr if self.stderr else "")).strip()


def ssh_connect_kwargs(conn: HypervisorConnection, host: str | None = None, port: int | None = None) -> dict:
    kwargs: dict = {
        "host": host or conn.host,
        "port": port or conn.port or 22,
        "username": conn.username,
        "known_hosts": None,
        "connect_timeout": 15,
    }
    if conn.ssh_private_key is not None:
        kwargs["client_keys"] = [asyncssh.import_private_key(conn.secret("ssh_private_key"))]
    if conn.password is not None:
        kwargs["password"] = conn.secret("password")
    return kwargs


# Lab ids name folders and containers: the same shape the lab spec model requires.
LAB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,47}$")


def data_dir() -> str:
    return os.path.realpath(os.getenv("LABFORGE_DATA_DIR", str(Path(__file__).resolve().parent.parent / "data")))


def inside_data_dir(path: str) -> str:
    """The real path, if it is inside the data folder; otherwise refuse (local mode writes only there)."""
    base, real = data_dir(), os.path.realpath(path)
    if real != base and not real.startswith(base + os.sep):
        raise ValueError(f"{path} is outside the LabForge data folder")
    return real


class CommandRunner:
    """Executes shell commands locally or over a single reusable SSH connection."""

    def __init__(self, conn: HypervisorConnection, use_sudo: bool = True) -> None:
        self.conn = conn
        self.local = conn.local or not conn.host or conn.host in ("localhost", "127.0.0.1")
        self.use_sudo = use_sudo
        self._ssh: asyncssh.SSHClientConnection | None = None

    async def __aenter__(self) -> "CommandRunner":
        if not self.local:
            self._ssh = await asyncssh.connect(**ssh_connect_kwargs(self.conn))
        return self

    async def __aexit__(self, *exc) -> None:
        if self._ssh is not None:
            self._ssh.close()
            await self._ssh.wait_closed()
            self._ssh = None

    def _wrap(self, command: str, sudo: bool) -> str:
        if not sudo or not self.use_sudo:
            return command
        if self.local and os.geteuid() == 0:
            return command
        if not self.local and self.conn.username == "root":
            return command
        if not self.local and self.conn.password is not None:
            return f"sudo -S -p '' bash -c {shlex.quote(command)}"
        return f"sudo -n bash -c {shlex.quote(command)}"

    async def run(self, command: str, sudo: bool = False, timeout: float = 600) -> CommandResult:
        wrapped = self._wrap(command, sudo)
        if self.local:
            proc = await asyncio.create_subprocess_shell(
                wrapped, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            try:
                out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            except asyncio.TimeoutError:
                proc.kill()
                return CommandResult(124, "", f"command timed out after {timeout}s: {command}")
            return CommandResult(proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace"))
        return await self._run_ssh(wrapped, command, sudo, timeout)

    async def _run_ssh(self, wrapped: str, command: str, sudo: bool, timeout: float) -> CommandResult:
        assert self._ssh is not None, "CommandRunner must be used as an async context manager"
        stdin = None
        if sudo and self.conn.password is not None and self.conn.username != "root":
            stdin = self.conn.secret("password") + "\n"
        try:
            result = await asyncio.wait_for(self._ssh.run(wrapped, input=stdin, check=False), timeout=timeout)
        except asyncio.TimeoutError:
            return CommandResult(124, "", f"command timed out after {timeout}s: {command}")
        return CommandResult(
            result.exit_status if result.exit_status is not None else 255,
            str(result.stdout or ""),
            str(result.stderr or ""),
        )

    async def run_argv(self, argv: list[str], sudo: bool = False, timeout: float = 600) -> CommandResult:
        """One program and its arguments, for commands that carry a value from a request. Locally no
        shell is involved: the values are arguments, never parsed as shell text. Over SSH the remote
        shell gets each argument quoted."""
        if not self.local:
            command = shlex.join(argv)
            return await self._run_ssh(self._wrap(command, sudo), command, sudo, timeout)
        if sudo and self.use_sudo and os.geteuid() != 0:
            argv = ["sudo", "-n", *argv]
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            return CommandResult(124, "", f"command timed out after {timeout}s: {shlex.join(argv)}")
        return CommandResult(proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace"))

    async def write_file(self, remote_path: str, content: str) -> None:
        if self.local:
            path = Path(inside_data_dir(remote_path))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            return
        assert self._ssh is not None
        await self._ssh.run(f"mkdir -p {shlex.quote(str(Path(remote_path).parent))}", check=True)
        async with self._ssh.start_sftp_client() as sftp:
            async with sftp.open(remote_path, "w") as fh:
                await fh.write(content)

    async def workdir(self, lab_id: str) -> str:
        if not LAB_ID_RE.match(lab_id):
            raise ValueError(f"lab id {lab_id!r} is not a plain identifier")
        if self.local:
            base = Path(inside_data_dir(os.path.join(data_dir(), "labs", lab_id)))
            base.mkdir(parents=True, exist_ok=True)
            return str(base)
        result = await self.run("echo $HOME")
        home = result.stdout.strip() or "/tmp"
        path = f"{home}/labforge/{lab_id}"
        await self.run(f"mkdir -p {shlex.quote(path)}")
        return path
