"""Raw captures. tshark does the dissection; without it, say what to do instead."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from ..models import CaptureError

MAGIC = (
    b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",  # pcap, microseconds
    b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1",  # pcap, nanoseconds
    b"\x0a\x0d\x0d\x0a",  # pcapng
    b"\x1f\x8b",  # either one, gzipped: tshark opens it
)
PLACES = ("/Applications/Wireshark.app/Contents/MacOS/tshark", r"C:\Program Files\Wireshark\tshark.exe")
TIMEOUT_S = 180
MISSING = (
    "Reading .pcap files needs tshark, which is not installed here. Either install Wireshark "
    "(macOS: brew install wireshark, Debian/Ubuntu: apt install tshark), or bring the capture in another form: "
    "run `tshark -r capture.pcap -T json > capture.json` on a computer that has it, or export a .har "
    "from the browser's Network tab."
)


def is_pcap(data: bytes) -> bool:
    return data.startswith(MAGIC)


def find_tshark() -> str | None:
    return shutil.which("tshark") or next((p for p in PLACES if Path(p).is_file()), None)


def to_json(data: bytes, keylog: Path | None = None) -> bytes:
    tshark = find_tshark()
    if not tshark:
        raise CaptureError(MISSING)
    with tempfile.TemporaryDirectory(prefix="realityreplay-") as folder:
        capture = Path(folder) / "capture"
        capture.write_bytes(data)
        # -n: never look the addresses in somebody's capture up in DNS.
        command = [tshark, "-n", "-r", str(capture), "-Y", "tcp", "-T", "json"]
        if keylog:
            command += ["-o", f"tls.keylog_file:{keylog.resolve()}"]
        try:
            done = subprocess.run(command, capture_output=True, timeout=TIMEOUT_S, check=False)
        except subprocess.TimeoutExpired as exc:
            raise CaptureError(
                f"tshark took longer than {TIMEOUT_S} seconds. Cut the capture down first, for example: "
                "tshark -r capture.pcap -Y 'tcp.port == 443' -w smaller.pcap"
            ) from exc
        except OSError as exc:
            raise CaptureError(f"tshark could not be started: {exc.strerror}") from exc
    if done.returncode and not done.stdout.strip().endswith(b"]"):
        lines = done.stderr.decode(errors="replace").replace(str(capture), "the capture").strip().splitlines()
        raise CaptureError(f"tshark could not read this capture: {lines[-1] if lines else 'no reason given'}")
    return done.stdout
