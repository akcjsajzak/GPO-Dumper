"""JSON serialisation of a Report."""
from __future__ import annotations

import json

from ..model import Report


def render(report: Report, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent, default=str, ensure_ascii=False)
