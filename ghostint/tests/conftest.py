import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# O app só aceita Host local; o TestClient usa "testserver".
os.environ.setdefault("GHOSTINT_ALLOWED_HOSTS", "testserver")
