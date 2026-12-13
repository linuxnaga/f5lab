import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("LABFORGE_DATA_DIR", tempfile.mkdtemp(prefix="labforge-test-"))
os.environ.pop("OPENAI_API_KEY", None)
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("GOOGLE_API_KEY", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
