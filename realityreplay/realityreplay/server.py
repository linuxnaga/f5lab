"""The Studio: a local web page over the same parser, sanitizer and compiler the command line uses.

It keeps nothing. The page holds the session and sends it back with each request, so a capture never
outlives the browser tab.
"""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__
from .compiler import PORT, resource, slug, smoke_commands, zip_bundle
from .models import CaptureError, ReplaySession
from .parsers import parse_bytes
from .sanitizer import RULES, SanitizeOptions, sanitize

MAX_UPLOAD = 200 * 1024 * 1024
SAMPLES = {
    "flaky_checkout": ("flaky_checkout.har", "Flaky checkout", "HAR: a slow drip, a 502, then 200 OK on the retry"),
    "tcp_reset_storm": ("tcp_reset_storm.json", "TCP reset storm", "tshark JSON: resets mid-body, a cut-off body, a stall"),
}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

app = FastAPI(title="RealityReplay Studio", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
# A web page elsewhere could point its own name at 127.0.0.1 and talk to the Studio. Its Host header gives it away.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]"])


class Work(BaseModel):
    session: ReplaySession
    sanitize: SanitizeOptions = Field(default_factory=SanitizeOptions)
    port: int = Field(PORT, ge=1, le=65535)

    def cleaned(self) -> ReplaySession:
        return sanitize(self.session, self.sanitize)[0]


@app.exception_handler(CaptureError)
def _capture_error(_: Request, exc: CaptureError) -> JSONResponse:
    return JSONResponse({"detail": str(exc)}, 400)


@app.exception_handler(RequestValidationError)
def _invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
    first = exc.errors()[0]
    where = " → ".join(str(p) for p in first["loc"] if p != "body")
    return JSONResponse({"detail": f"{where}: {first['msg'].removeprefix('Value error, ')}"}, 422)


@app.get("/", response_class=HTMLResponse)
def studio() -> HTMLResponse:
    samples = [{"id": key, "title": title, "about": about} for key, (_, title, about) in SAMPLES.items()]
    # "<" is escaped so that nothing in the data can end the script element.
    config = json.dumps({"version": __version__, "rules": RULES, "samples": samples, "port": PORT}).replace("<", "\\u003c")
    page = resource("templates", "studio.html").read_text(encoding="utf-8").replace("/*CONFIG*/null", config)
    return HTMLResponse(page, headers=HEADERS)


def _loaded(session: ReplaySession) -> dict:
    return {"session": session.model_dump(mode="json"), "found": sanitize(session, SanitizeOptions())[1]}


@app.get("/api/samples/{key}")
def sample(key: str) -> dict:
    if key not in SAMPLES:
        raise HTTPException(404, "There is no such sample.")
    filename = SAMPLES[key][0]
    return _loaded(parse_bytes(resource("samples", filename).read_bytes(), filename))


@app.post("/api/parse")
def parse(file: Annotated[UploadFile, File()]) -> dict:
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "The file is larger than 200 MB. Cut the capture down to the calls you need first.")
    return _loaded(parse_bytes(data, file.filename or "capture"))


@app.post("/api/scan")
def scan(work: Work) -> dict:
    """What every rule would find, whether or not it is switched on."""
    everything = work.sanitize.model_copy(update={"rules": list(RULES)})
    return {"found": sanitize(work.session, everything)[1]}


@app.post("/api/smoke")
def smoke(work: Work) -> dict:
    return {"commands": smoke_commands(work.cleaned(), f"http://127.0.0.1:{work.port}")}


@app.post("/api/export")
def export(work: Work) -> Response:
    session = work.cleaned()
    name = f"{slug(session.name)}-replay.zip"
    return Response(zip_bundle(session, work.port), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})
