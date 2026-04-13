from __future__ import annotations

import json
from pathlib import Path

from src import config
from src.utils_io import ensure_parent_dir


def generate_json_set(sizes: list[str]) -> None:
    out_dir = config.INPUT_DIR / "json"
    out_dir.mkdir(parents=True, exist_ok=True)

    template = {
        "type": "event",
        "source": "generator",
        "payload": {
            "user": {"id": 123, "role": "student"},
            "items": [{"k": "alpha", "v": 1}, {"k": "beta", "v": 2}],
            "flags": [True, False, True, True],
        },
    }

    for s in sizes:
        n = config.SIZES[s]
        ensure_parent_dir(out_dir / f"json_{s}.json")
        with open(out_dir / f"json_{s}.json", "wb") as f:
            f.write(b'{"records":[')
            first = True
            while f.tell() < n - 10:
                if not first:
                    f.write(b",")
                first = False
                f.write(json.dumps(template, separators=(",", ":"), sort_keys=True).encode("utf-8"))
            f.write(b"]}")
            f.truncate(n)
