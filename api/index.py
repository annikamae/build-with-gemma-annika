import os
import sys
from pathlib import Path

# Ensure the repository root is on sys.path so package-style imports
# (e.g. "from prototype.backend.main import app") resolve correctly
# regardless of the working directory Vercel uses.
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Tell the backend to write JSONL fallbacks to /tmp (the only writable
# directory on Vercel's read-only filesystem).
os.environ.setdefault("VERCEL", "1")

from mangum import Mangum
from prototype.backend.main import app

handler = Mangum(app)
