"""The toolkit's other Python projects (protodiff/, realityreplay/), which the backend uses without installing them."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path


def find(package: str, module: str) -> None:
    """Make a package importable: the installed one, else the copy next to the backend in this repository, else
    the one in the backend's image. A folder that only has the package's name (the project folder, seen from
    the repository root) is not the package, which is why one of its modules is asked for."""
    try:
        importlib.import_module(f"{package}.{module}")
        return
    except ModuleNotFoundError as e:
        if not (e.name or "").startswith(package):
            raise  # the package is there; something it needs is not
    for name in [m for m in sys.modules if m == package or m.startswith(package + ".")]:
        del sys.modules[name]
    for where in (Path(__file__).resolve().parents[2] / package, Path("/opt") / package):
        if (where / package / f"{module}.py").exists():
            sys.path.insert(0, str(where))
            return
