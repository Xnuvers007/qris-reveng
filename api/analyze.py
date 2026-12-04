from __future__ import annotations

import sys
from pathlib import Path

API_DIR = Path(__file__).resolve().parent
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from index import api_analyze, create_route_app  # noqa: E402

app = create_route_app('/api/analyze', api_analyze, ['GET', 'POST'])
