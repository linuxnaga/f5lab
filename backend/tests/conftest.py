import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("LABFORGE_DATA_DIR", tempfile.mkdtemp(prefix="labforge-test-"))
os.environ.pop("OPENAI_API_KEY", None)
os.environ.pop("GEMINI_API_KEY", None)
for _name in ("GOOGLE_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE", "LABFORGE_CLAUDE_SIGNED_IN", "OLLAMA_MODEL", "LABFORGE_PROVIDER"):
    os.environ.pop(_name, None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402
import pytest  # noqa: E402


class _Recorder:
    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return self.handler(request)


@pytest.fixture
def patch_httpx(monkeypatch):
    original = httpx.AsyncClient.__init__

    def install(handler):
        recorder = _Recorder(handler)

        def init(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(recorder)
            original(self, *args, **kwargs)

        monkeypatch.setattr(httpx.AsyncClient, "__init__", init)
        return recorder

    return install
